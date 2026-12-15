// Command genplatforms builds platforms.json.gz, the roots Apple, Google
// Chrome, and Microsoft trust for TLS servers, from the CCADB's report of
// every root and its status in each root program
// (AllIncludedRootCertsCSV) and its certificate reports
// (AllCertificatePEMsCSVFormat, one per NotBeforeYear). Only roots one of
// the three trusts for server authentication are kept. scripts/update-roots.sh
// runs it.
//
//	go run ./internal/truststore/genplatforms ROOTS.csv OUT.json.gz PEMS.csv...
package main

import (
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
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
	PEM       string `json:"pem"`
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
	if len(os.Args) < 4 {
		return errors.New("usage: genplatforms ROOTS.csv OUT.json.gz PEMS.csv [PEMS.csv]")
	}
	rows, err := readCSV(os.Args[1])
	if err != nil {
		return err
	}
	pems := map[string]string{}
	for _, p := range os.Args[3:] {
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
		if !x.Apple && !x.Chrome && x.Microsoft == "" {
			continue
		}
		if x.PEM = pems[x.SHA256]; x.PEM == "" {
			return fmt.Errorf("no certificate for %s (%s)", x.Name, x.SHA256)
		}
		out = append(out, x)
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
	if old, err := os.ReadFile(os.Args[2]); err == nil && bytes.Equal(old, buf.Bytes()) { //nolint:gosec // the output path given
		return nil
	}
	return os.WriteFile(os.Args[2], buf.Bytes(), 0o600) //nolint:gosec // the output path the update script gives
}
