package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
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
	// yawast tls: more targets from a file, and a report per target.
	targetsFile string
	outDir      string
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
	targets := append([]string(nil), args...)
	if o.targetsFile != "" {
		more, err := readTargets(o.targetsFile)
		if err != nil {
			return usageErr(err)
		}
		targets = append(targets, more...)
	}
	if o.config != "" {
		cfg, err := applyConfig(cmd.Flags(), o.config)
		if err != nil {
			return usageErr(err)
		}
		if len(targets) == 0 && cfg.target != "" {
			targets = []string{cfg.target}
		}
		ignores = cfg.ignores
		accounts = cfg.auth
	}
	if len(targets) == 0 {
		return usageErr(errors.New("no target: give one, or set target in --config"))
	}
	if err := checkMultiOutput(o, len(targets)); err != nil {
		return usageErr(err)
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
	if _, err := output.New(o.format, io.Discard); err != nil {
		return usageErr(err)
	}
	if err := preparePDF(cmd, o.format, o.outFile != "" || o.outDir != ""); err != nil {
		return usageErr(err)
	}

	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// One output file for every target (--output), or one per target
	// (--output-dir), or stdout.
	out := cmd.OutOrStdout()
	if o.outFile != "" {
		fh, err := os.Create(o.outFile)
		if err != nil {
			return &ExitError{Code: ExitFailure, Err: err}
		}
		defer fh.Close()
		out = fh
	}
	found, failed := false, 0
	for _, target := range targets {
		w := out
		if o.outDir != "" {
			fh, err := os.Create(filepath.Join(o.outDir, reportName(target, o.format)))
			if err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			defer fh.Close()
			w = fh
		}
		rep, err := scanTarget(ctx, cmd, g, o, mode, target, w, tri, accounts)
		if err != nil {
			if len(targets) == 1 {
				return err
			}
			// Several targets: one that fails doesn't stop the others.
			fmt.Fprintf(cmd.ErrOrStderr(), "%s: %v\n", target, err)
			failed++
			continue
		}
		if failEnabled {
			for _, f := range rep.Findings {
				if f.Severity >= failOn && triage.Active(f) {
					found = true
				}
			}
		}
	}
	switch {
	case failed > 0:
		return &ExitError{Code: ExitFailure, Err: fmt.Errorf("%d of %d targets could not be scanned", failed, len(targets))}
	case found:
		return &ExitError{Code: ExitFindings}
	}
	return nil
}

// scanTarget scans one target, writing its report to w.
func scanTarget(ctx context.Context, cmd *cobra.Command, g *globalOpts, o *selectionOpts, mode scan.Mode, target string,
	w io.Writer, tri *triage.Set, accounts *auth.Config) (*finding.Report, error) {
	opts, err := scan.FromFlags(cmd.Flags(), true) // only what was set: defaults can depend on --profile
	if err != nil {
		return nil, usageErr(err)
	}
	writer, err := output.New(o.format, w)
	if err != nil {
		return nil, usageErr(err)
	}
	req := scan.Request{
		Mode: mode, Target: target,
		Checks: o.checks, Tags: o.tags, Exclude: o.exclude, Enable: o.enable, Level: o.level,
		Options: opts, Auth: accounts, Log: g.logger(cmd.ErrOrStderr()),
	}
	if !tri.Empty() {
		req.Triage = tri.Apply
		req.PreviousTicketKeys, req.PreviousAt = tri.TicketKeys, tri.BaselineAt
	}
	plan, err := scan.Prepare(ctx, req, scan.Policy{})
	if err != nil {
		return nil, usageErr(err)
	}
	defer plan.Close()
	if plan.Config.Level >= engine.Dangerous {
		warnDangerous(cmd.ErrOrStderr(), plan.Config.Checks)
	}
	rep, runErr := plan.Run(ctx, writer)
	// Always write what we have, even for an interrupted scan.
	if err := writer.Finish(rep); err != nil {
		return nil, &ExitError{Code: ExitFailure, Err: fmt.Errorf("writing output: %w", err)}
	}
	if runErr != nil {
		return nil, &ExitError{Code: ExitFailure, Err: fmt.Errorf("scan aborted: %w", runErr)}
	}
	return rep, nil
}

// concatenable are the formats whose reports can follow one another in a
// stream: several targets' JSON, SARIF, JUnit, HTML, or PDF need
// --output-dir.
var concatenable = map[string]bool{"text": true, "markdown": true, "jsonl": true}

// preparePDF readies a PDF report before anything runs: it's printed with
// Chrome or Chromium (--browser, where the command has it), so one must be
// there, and it isn't written to a terminal. toFile says the report goes to
// a file.
func preparePDF(cmd *cobra.Command, format string, toFile bool) error {
	if !strings.EqualFold(format, "pdf") {
		return nil
	}
	if f := cmd.Flags().Lookup("browser"); f != nil {
		output.PDFBrowser = f.Value.String()
	}
	if !output.PDFAvailable() {
		return errors.New("--format pdf prints the report with Chrome or Chromium, and none was found (install one, or set --browser)")
	}
	if !toFile {
		if fh, ok := cmd.OutOrStdout().(*os.File); ok {
			if fi, err := fh.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
				return errors.New("--format pdf writes a binary file: give --output (or redirect it)")
			}
		}
	}
	return nil
}

// checkMultiOutput refuses output that several targets' reports would make
// invalid, and --output-dir with --output.
func checkMultiOutput(o *selectionOpts, n int) error {
	switch {
	case o.outDir != "" && o.outFile != "":
		return errors.New("--output and --output-dir: use one")
	case o.outDir != "":
		if fi, err := os.Stat(o.outDir); err != nil || !fi.IsDir() {
			return fmt.Errorf("--output-dir %s: not a directory", o.outDir)
		}
	case n > 1 && !concatenable[o.format]:
		return fmt.Errorf("%d targets in %s: use --output-dir for a report per target (or --format text, markdown, or jsonl)", n, o.format)
	}
	return nil
}

// readTargets reads a target list: one per line; blank lines and # comments
// are skipped.
func readTargets(path string) ([]string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // the file the user named
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no targets", path)
	}
	return out, nil
}

// reportExt is each format's file extension.
var reportExt = map[string]string{"text": "txt", "json": "json", "jsonl": "jsonl", "sarif": "sarif", "markdown": "md",
	"junit": "xml", "html": "html", "pdf": "pdf"}

// reportName is a target's report file name: its host and port, with
// anything else replaced.
func reportName(target, format string) string {
	name := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-':
			return r
		}
		return '_'
	}, target)
	return name + "." + reportExt[format]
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
