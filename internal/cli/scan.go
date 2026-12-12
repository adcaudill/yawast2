package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/adcaudill/yawast2/internal/output"
	"github.com/adcaudill/yawast2/internal/scan"
	"github.com/adcaudill/yawast2/internal/triage"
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
	config                string
	ignoreFile            string
	baseline              string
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
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(cmd, g, o, scan.Web, args)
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
	f.StringVar(&o.level, "level", "safe", "maximum intrusiveness: passive, safe, intrusive, or dangerous (test and lab systems only)")
	f.StringVarP(&o.format, "format", "f", "text", "output format: "+strings.Join(output.Formats, ", "))
	f.StringVarP(&o.outFile, "output", "o", "", "write output to a file instead of stdout")
	f.StringVar(&o.failOn, "fail-on", "none", "exit 1 if any finding is at or above this severity (info, low, medium, high, critical, none); "+
		"suppressed findings, and those unchanged from --baseline, do not count")
	f.StringVar(&o.config, "config", "", "read settings from a YAML file: flag names as keys, plus target, ignore, and auth (accounts to sign in as); command-line flags win")
	f.StringVar(&o.ignoreFile, "ignore-file", "", "YAML file of ignore rules (fingerprint, rule, url; each with a reason and optional expires)")
	f.StringVar(&o.baseline, "baseline", "", "a previous JSON report: findings in it are marked unchanged, others new, and only new ones fail the build")
	scan.AddFlags(f, mode, nil)
}

func usageErr(err error) error { return &ExitError{Code: ExitFailure, Err: err} }

func runScan(cmd *cobra.Command, g *globalOpts, o *selectionOpts, mode scan.Mode, args []string) error {
	var ignores []triage.Ignore
	var accounts *auth.Config
	target := ""
	if len(args) > 0 {
		target = args[0]
	}
	if o.config != "" {
		cfg, err := applyConfig(cmd.Flags(), o.config)
		if err != nil {
			return usageErr(err)
		}
		if target == "" {
			target = cfg.target
		}
		ignores = cfg.ignores
		accounts = cfg.auth
	}
	if target == "" {
		return usageErr(errors.New("no target: give one, or set target in --config"))
	}
	if o.ignoreFile != "" {
		more, err := triage.LoadIgnoreFile(o.ignoreFile)
		if err != nil {
			return usageErr(err)
		}
		ignores = append(ignores, more...)
	}
	tri, err := triage.New(ignores, o.baseline, time.Now())
	if err != nil {
		return usageErr(err)
	}
	for _, ig := range tri.Expired {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: ignore rule (%s) expired on %s and no longer applies\n", ig, ig.Expires)
	}
	failOn, failEnabled, err := parseFailOn(o.failOn)
	if err != nil {
		return usageErr(err)
	}
	opts, err := scan.FromFlags(cmd.Flags(), true) // only what was set: defaults can depend on --profile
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
	req := scan.Request{
		Mode: mode, Target: target,
		Checks: o.checks, Tags: o.tags, Exclude: o.exclude, Enable: o.enable, Level: o.level,
		Options: opts, Auth: accounts, Log: g.logger(cmd.ErrOrStderr()),
	}
	if !tri.Empty() {
		req.Triage = tri.Apply
	}
	plan, err := scan.Prepare(ctx, req, scan.Policy{})
	if err != nil {
		return usageErr(err)
	}
	defer plan.Close()
	if plan.Config.Level >= engine.Dangerous {
		warnDangerous(cmd.ErrOrStderr(), plan.Config.Checks)
	}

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
			if f.Severity >= failOn && triage.Active(f) {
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

// warnDangerous warns that --level dangerous runs checks that can disrupt
// the target, naming those this scan includes.
func warnDangerous(w io.Writer, checks []engine.Check) {
	var names []string
	for _, c := range checks {
		if m := c.Meta(); m.Intrusiveness >= engine.Dangerous {
			names = append(names, m.ID)
		}
	}
	fmt.Fprintln(w, "WARNING: --level dangerous runs checks that confirm a vulnerability by triggering it. Even with "+
		"harmless payloads, they can crash a service or leave it unstable. Use it only on test and lab systems you "+
		"are prepared to disrupt, never on production.")
	if len(names) == 0 {
		fmt.Fprintln(w, "         (No dangerous checks are selected in this scan.)")
	} else {
		fmt.Fprintln(w, "         Dangerous checks in this scan: "+strings.Join(names, ", "))
	}
}
