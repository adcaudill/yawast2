// Command gen converts iptoasn.com's ip2asn-combined.tsv.gz to the compact
// format embedded in internal/asn (see scripts/update-asn.sh).
package main

import (
	"bytes"
	"fmt"
	"os"

	"github.com/adcaudill/yawast2/internal/asn"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: gen ip2asn-combined.tsv.gz asn.bin.gz")
		os.Exit(2)
	}
	data, err := os.ReadFile(os.Args[1]) //nolint:gosec // a maintainer-supplied path
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	out, err := asn.Build(bytes.NewReader(data))
	if err == nil {
		_, err = asn.Decode(out, "check") // verify the output reads back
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
