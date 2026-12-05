// Command reportschema writes the report's JSON Schema to the site
// (docs/schema/report.json); scripts/update-site-data.sh runs it.
package main

import (
	"fmt"
	"os"

	"github.com/adcaudill/yawast2/internal/reportschema"
)

func main() {
	b, err := reportschema.JSON()
	if err == nil {
		err = os.WriteFile("docs/schema/report.json", b, 0o644) //nolint:gosec // a public file
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
