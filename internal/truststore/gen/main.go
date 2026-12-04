// Command gen converts the CCADB report of Mozilla's included CA
// certificates (CSV) to the roots.json embedded in internal/truststore: the
// roots trusted for websites, with their TLS distrust-after dates. See
// scripts/update-roots.sh.
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/truststore"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: gen IncludedCACertificateReportPEMCSV.csv roots.json")
		os.Exit(2)
	}
	out, err := convert(os.Args[1])
	if err == nil {
		_, err = truststore.Parse(out, "check") // verify the output reads back
	}
	if err == nil {
		err = os.WriteFile(os.Args[2], out, 0o644) //nolint:gosec // data file in the repository
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("wrote %s (%d bytes)\n", os.Args[2], len(out))
}

func convert(path string) ([]byte, error) {
	data, err := os.ReadFile(path) //nolint:gosec // a maintainer-supplied path
	if err != nil {
		return nil, err
	}
	rows, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if err != nil {
		return nil, err
	}
	if len(rows) < 2 {
		return nil, fmt.Errorf("no rows")
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[strings.TrimSpace(h)] = i
	}
	for _, need := range []string{"Owner", "Common Name or Certificate Name", "Trust Bits", "Distrust for TLS After Date", "PEM Info"} {
		if _, ok := col[need]; !ok {
			return nil, fmt.Errorf("column %q missing", need)
		}
	}
	type root struct {
		key string
		truststore.Root
	}
	var roots []root
	for _, r := range rows[1:] {
		// Roots trusted for websites, and roots distrusted for TLS after a
		// date (whose Websites bit the report may no longer show): their
		// certificates issued before that date remain trusted.
		distrustDate := strings.TrimSpace(r[col["Distrust for TLS After Date"]])
		if !strings.Contains(r[col["Trust Bits"]], "Websites") && distrustDate == "" {
			continue
		}
		block, _ := pem.Decode([]byte(strings.Trim(r[col["PEM Info"]], "'\" \n")))
		if block == nil {
			return nil, fmt.Errorf("%s: no PEM", r[col["Common Name or Certificate Name"]])
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, fmt.Errorf("%s: %w", r[col["Common Name or Certificate Name"]], err)
		}
		distrust := ""
		if d := distrustDate; d != "" {
			t, err := time.Parse("2006.01.02", d)
			if err != nil {
				return nil, fmt.Errorf("%s: distrust date %q: %w", r[col["Common Name or Certificate Name"]], d, err)
			}
			distrust = t.Format("2006-01-02")
		}
		sum := sha256.Sum256(block.Bytes)
		roots = append(roots, root{hex.EncodeToString(sum[:]), truststore.Root{
			Name:          r[col["Common Name or Certificate Name"]],
			Owner:         r[col["Owner"]],
			DistrustAfter: distrust,
			PEM:           string(pem.EncodeToMemory(block)),
		}})
	}
	if len(roots) < 50 {
		return nil, fmt.Errorf("only %d website roots: the report format may have changed", len(roots))
	}
	sort.Slice(roots, func(i, j int) bool { return roots[i].key < roots[j].key })
	list := make([]truststore.Root, len(roots))
	for i, r := range roots {
		list[i] = r.Root
	}
	out, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}
