// Package cli implements the yawast command-line interface.
package cli

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/spf13/cobra"

	_ "github.com/adcaudill/yawast2/checks/all" // register built-in checks
	"github.com/adcaudill/yawast2/internal/version"
)

// Exit codes. These are part of the CI contract; do not change them.
const (
	ExitOK       = 0
	ExitFindings = 1 // findings at or above --fail-on
	ExitFailure  = 2 // usage or runtime error
)

// ExitError carries a specific process exit code.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("exit %d", e.Code)
	}
	return e.Err.Error()
}

func (e *ExitError) Unwrap() error { return e.Err }

type globalOpts struct {
	debug bool
}

// Execute runs the CLI and returns the process exit code.
func Execute(args []string, stdout, stderr io.Writer) int {
	root := newRootCmd(stdout, stderr)
	root.SetArgs(args)
	err := root.Execute()
	if err == nil {
		return ExitOK
	}
	var ee *ExitError
	if errors.As(err, &ee) {
		if ee.Err != nil {
			fmt.Fprintln(stderr, "error:", ee.Err)
		}
		return ee.Code
	}
	fmt.Fprintln(stderr, "error:", err)
	return ExitFailure
}

func newRootCmd(stdout, stderr io.Writer) *cobra.Command {
	g := &globalOpts{}
	root := &cobra.Command{
		Use:   "yawast",
		Short: "Web application security scanner built for automation",
		Long: "yawast scans web applications for security issues: TLS and header\n" +
			"configuration, information disclosure, and injection flaws. It is designed\n" +
			"for CI pipelines and automated agents: selectable checks, structured output,\n" +
			"and stable exit codes.",
		Version:       version.String(),
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.PersistentFlags().BoolVar(&g.debug, "debug", false, "write debug logs to stderr")

	root.AddCommand(
		newScanCmd(g),
		newTLSCmd(g),
		newDNSCmd(g),
		newMailCmd(g),
		newSSHCmd(g),
		newMCPCmd(),
		newAuthCmd(g),
		newChecksCmd(),
		newRulesCmd(),
		newReportCmd(),
		&cobra.Command{
			Use:   "version",
			Short: "Print the version",
			Run:   func(cmd *cobra.Command, _ []string) { fmt.Fprintln(cmd.OutOrStdout(), version.String()) },
		},
	)
	return root
}

func (g *globalOpts) logger(w io.Writer) *slog.Logger {
	if !g.debug {
		return slog.New(slog.DiscardHandler)
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// Main is the entry point used by cmd/yawast.
func Main() { os.Exit(Execute(os.Args[1:], os.Stdout, os.Stderr)) }
