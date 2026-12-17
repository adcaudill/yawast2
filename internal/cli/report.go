package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/adcaudill/yawast2/internal/output"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// newReportCmd renders a saved JSON report in another format, so one scan
// can produce SARIF, a Markdown summary, and JUnit XML.
func newReportCmd() *cobra.Command {
	var format, outFile, browserPath string
	cmd := &cobra.Command{
		Use:   "report <report.json>",
		Short: "Render a saved JSON report in another format",
		Example: `  yawast scan https://staging.example.com --format json -o report.json
  yawast report report.json --format sarif -o report.sarif
  yawast report report.json --format pdf -o report.pdf
  yawast report report.json --format markdown >> "$GITHUB_STEP_SUMMARY"`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			b, err := os.ReadFile(args[0])
			if err != nil {
				return usageErr(err)
			}
			var rep finding.Report
			if err := json.Unmarshal(b, &rep); err != nil || rep.SchemaVersion == "" {
				return usageErr(errors.New(args[0] + ": not a yawast JSON report (--format json)"))
			}
			if err := preparePDF(cmd, format, outFile != ""); err != nil {
				return usageErr(err)
			}
			out := cmd.OutOrStdout()
			if outFile != "" {
				fh, err := os.Create(outFile) //nolint:gosec // a file the user names
				if err != nil {
					return &ExitError{Code: ExitFailure, Err: err}
				}
				defer fh.Close()
				out = fh
			}
			w, err := output.New(format, out)
			if err != nil {
				return usageErr(err)
			}
			if err := w.Finish(&rep); err != nil {
				return &ExitError{Code: ExitFailure, Err: fmt.Errorf("writing output: %w", err)}
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&format, "format", "f", "text", "output format: "+strings.Join(output.Formats, ", "))
	cmd.Flags().StringVarP(&outFile, "output", "o", "", "write output to a file instead of stdout")
	cmd.Flags().StringVar(&browserPath, "browser", "", "Chrome or Chromium executable, for --format pdf (default: found in PATH or the usual install locations)")
	return cmd
}
