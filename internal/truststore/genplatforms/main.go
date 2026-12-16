// Command genplatforms builds platforms.json.gz, the roots Apple, Google
// Chrome, and Microsoft trust for TLS servers, from the CCADB's report of
// every root and its status in each root program
// (AllIncludedRootCertsCSV) and its certificate reports
// (AllCertificatePEMsCSVFormat, one per NotBeforeYear); and Android's and
// Java's, which aren't in the CCADB, from the stores themselves: AOSP's
// (the Conscrypt module's ca-certificates/files, a directory of PEM files)
// and a JDK's cacerts (keytool -list -rfc). Only roots one of them trusts
// for server authentication are kept. scripts/update-roots.sh runs it.
//
//	go run ./internal/truststore/genplatforms [-android DIR] [-java PEMS] ROOTS.csv OUT.json.gz PEMS.csv...
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/x509"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// root is one entry of platforms.json.gz.
type root struct {
	Name      string `json:"name"`
	Owner     string `json:"owner"`
	SHA256    string `json:"sha256"`
	Apple     bool   `json:"apple,omitempty"`
	Chrome    bool   `json:"chrome,omitempty"`
	Microsoft string `json:"microsoft,omitempty"` // "included", or "notbefore" (no new certificates)
	Android   bool   `json:"android,omitempty"`
	Java      bool   `json:"java,omitempty"`
	PEM       string `json:"pem"`
}

// storeCert is a root read from a store's own files.
type storeCert struct {
	cert *x509.Certificate
	pem  string
}

// readPEMs returns the certificates in the files given, by SHA-256.
func readPEMs(files ...string) (map[string]storeCert, error) {
	out := map[string]storeCert{}
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // the store files the update script fetched
		if err != nil {
			return nil, err
		}
		for {
			var block *pem.Block
			block, b = pem.Decode(b)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", f, err)
			}
			sum := sha256.Sum256(c.Raw)
			out[strings.ToUpper(hex.EncodeToString(sum[:]))] = storeCert{c, string(pem.EncodeToMemory(block))}
		}
	}
	return out, nil
}

// store reads a store given as a directory of PEM files or one file of
// them; none for "", and an error for one that is implausibly small.
func store(name, path string, minimum int) (map[string]storeCert, error) {
	if path == "" {
		return nil, nil
	}
	files := []string{path}
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		entries, err := os.ReadDir(path)
		if err != nil {
			return nil, err
		}
		files = files[:0]
		for _, e := range entries {
			if !e.IsDir() {
				files = append(files, filepath.Join(path, e.Name()))
			}
		}
	}
	certs, err := readPEMs(files...)
	if err != nil {
		return nil, err
	}
	if len(certs) < minimum {
		return nil, fmt.Errorf("%s: only %d roots", name, len(certs))
	}
	return certs, nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func readCSV(path string) ([]map[string]string, error) {
	f, err := os.Open(path) //nolint:gosec // the CCADB reports the update script fetched
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.LazyQuotes = true
	head, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	var out []map[string]string
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		m := map[string]string{}
		for i, h := range head {
			if i < len(rec) {
				m[h] = rec[i]
			}
		}
		out = append(out, m)
	}
}

func run() error {
	androidDir := flag.String("android", "", "Android's CA store: a directory of PEM files")
	javaFile := flag.String("java", "", "a JDK's cacerts, as PEM")
	flag.Parse()
	args := flag.Args()
	if len(args) < 3 {
		return errors.New("usage: genplatforms [-android DIR] [-java PEMS] ROOTS.csv OUT.json.gz PEMS.csv [PEMS.csv]")
	}
	android, err := store("android", *androidDir, 100)
	if err != nil {
		return err
	}
	java, err := store("java", *javaFile, 80)
	if err != nil {
		return err
	}
	rows, err := readCSV(args[0])
	if err != nil {
		return err
	}
	pems := map[string]string{}
	for _, p := range args[2:] {
		recs, err := readCSV(p)
		if err != nil {
			return err
		}
		for _, r := range recs {
			if fp, pem := r["SHA-256 Fingerprint"], r["X.509 Certificate (PEM)"]; fp != "" && strings.Contains(pem, "BEGIN CERTIFICATE") {
				pems[strings.ToUpper(fp)] = strings.TrimSpace(pem) + "\n"
			}
		}
	}
	var out []root
	for _, r := range rows {
		x := root{Name: r["Certificate Name"], Owner: r["CA Owner"], SHA256: strings.ToUpper(r["SHA-256 Fingerprint"])}
		x.Apple = r["Apple Status"] == "Included" && strings.Contains(r["Apple Trust Bits"], "serverAuth")
		x.Chrome = r["Google Chrome Status"] == "Included"
		if strings.Contains(r["Microsoft EKUs"], "Server Authentication") {
			switch r["Microsoft Status"] {
			case "Included":
				x.Microsoft = "included"
			case "NotBefore":
				x.Microsoft = "notbefore"
			}
		}
		_, x.Android = android[x.SHA256]
		_, x.Java = java[x.SHA256]
		if !x.Apple && !x.Chrome && x.Microsoft == "" && !x.Android && !x.Java {
			continue
		}
		if x.PEM = pems[x.SHA256]; x.PEM == "" {
			return fmt.Errorf("no certificate for %s (%s)", x.Name, x.SHA256)
		}
		out = append(out, x)
	}
	// Android's and Java's roots the CCADB doesn't list (ones the other
	// programs dropped, say), with their names from the certificate.
	seen := map[string]bool{}
	for _, x := range out {
		seen[x.SHA256] = true
	}
	for _, fp := range sortedKeys(android, java) {
		if seen[fp] {
			continue
		}
		a, inA := android[fp]
		j, inJ := java[fp]
		c := a
		if !inA {
			c = j
		}
		name := c.cert.Subject.CommonName
		if name == "" {
			name = c.cert.Subject.String()
		}
		owner := strings.Join(c.cert.Subject.Organization, ", ")
		out = append(out, root{Name: name, Owner: owner, SHA256: fp, Android: inA, Java: inJ, PEM: c.pem})
	}
	if len(out) < 100 {
		return fmt.Errorf("only %d roots: the report changed", len(out))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SHA256 < out[j].SHA256 })
	js, err := json.MarshalIndent(out, "", " ")
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	zw.ModTime = time.Time{} // deterministic
	_, _ = zw.Write(js)
	_ = zw.Close()
	if old, err := os.ReadFile(args[1]); err == nil && bytes.Equal(old, buf.Bytes()) {
		return nil
	}
	return os.WriteFile(args[1], buf.Bytes(), 0o600)
}

// sortedKeys returns the fingerprints in any of the stores, sorted.
func sortedKeys(stores ...map[string]storeCert) []string {
	set := map[string]bool{}
	for _, s := range stores {
		for k := range s {
			set[k] = true
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
