package cli

import (
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/adcaudill/yawast2/internal/output"
	"github.com/adcaudill/yawast2/internal/scan"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// selectionOpts are the check selection and output flags, which every scan
// command has. The scan options themselves come from scan.Options.
type selectionOpts struct {
	checks, tags, exclude []string
	enable                []string
	level                 string
	format                string
	outFile               string
	failOn                string
}

func newScanCmd(g *globalOpts) *cobra.Command {
	o := &selectionOpts{}
	cmd := &cobra.Command{
		Use:   "scan <url>",
		Short: "Scan a web application",
		Example: `  yawast scan https://example.com
  yawast scan https://example.com --checks 'http.*' --format sarif -o results.sarif
  yawast scan https://staging.example.com --level intrusive --fail-on medium
  yawast scan 'https://shop.example.com/item.php?id=7' --checks inject.sqli --param id
  yawast scan https://app.example.com/api/search --data '{"q":"x"}' --checks 'inject.*' --level intrusive`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(cmd, g, o, scan.Web, args[0])
		},
	}
	addScanFlags(cmd.Flags(), o, scan.Web)
	return cmd
}

// addScanFlags registers the selection and output flags, and mode's scan
// options.
func addScanFlags(f *pflag.FlagSet, o *selectionOpts, mode scan.Mode) {
	f.StringSliceVar(&o.checks, "checks", nil, "check ID patterns to run, e.g. 'http.*' (default: all)")
	f.StringSliceVar(&o.tags, "tags", nil, "only run checks with one of these tags")
	f.StringSliceVar(&o.exclude, "exclude", nil, "check ID patterns to skip")
	f.StringSliceVar(&o.enable, "enable", nil,
		"opt-in check ID patterns to run; these are off by default because they send many requests (see 'yawast checks list')")
	f.StringVar(&o.level, "level", "safe", "maximum intrusiveness: passive, safe, or intrusive")
	f.StringVarP(&o.format, "format", "f", "text", "output format: "+strings.Join(output.Formats, ", "))
	f.StringVarP(&o.outFile, "output", "o", "", "write output to a file instead of stdout")
	f.StringVar(&o.failOn, "fail-on", "none", "exit 1 if any finding is at or above this severity (info, low, medium, high, critical, none)")
	scan.AddFlags(f, mode, nil)
}

func usageErr(err error) error { return &ExitError{Code: ExitFailure, Err: err} }

func runScan(cmd *cobra.Command, g *globalOpts, o *selectionOpts, mode scan.Mode, target string) error {
	failOn, failEnabled, err := parseFailOn(o.failOn)
	if err != nil {
		return usageErr(err)
	}
	opts, err := scan.FromFlags(cmd.Flags(), false)
	if err != nil {
		return usageErr(err)
	}
	out := cmd.OutOrStdout()
	writer, err := output.New(o.format, out)
	if err != nil {
		return usageErr(err)
	}

	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	plan, err := scan.Prepare(ctx, scan.Request{
		Mode: mode, Target: target,
		Checks: o.checks, Tags: o.tags, Exclude: o.exclude, Enable: o.enable, Level: o.level,
		Options: opts, Log: g.logger(cmd.ErrOrStderr()),
	}, scan.Policy{})
	if err != nil {
		return usageErr(err)
	}
	defer plan.Close()

	if o.outFile != "" {
		fh, err := os.Create(o.outFile)
		if err != nil {
			return &ExitError{Code: ExitFailure, Err: err}
		}
		defer fh.Close()
		if writer, err = output.New(o.format, fh); err != nil {
			return usageErr(err)
		}
	}
	rep, runErr := plan.Run(ctx, writer)
	// Always write what we have, even for an interrupted scan.
	if err := writer.Finish(rep); err != nil {
		return &ExitError{Code: ExitFailure, Err: fmt.Errorf("writing output: %w", err)}
	}
	if runErr != nil {
		return &ExitError{Code: ExitFailure, Err: fmt.Errorf("scan aborted: %w", runErr)}
	}
	if failEnabled {
		for _, f := range rep.Findings {
			if f.Severity >= failOn {
				return &ExitError{Code: ExitFindings}
			}
		}
	}
	return nil
}

func parseFailOn(v string) (finding.Severity, bool, error) {
	if strings.EqualFold(v, "none") || v == "" {
		return 0, false, nil
	}
	s, err := finding.ParseSeverity(v)
	return s, err == nil, err
}
