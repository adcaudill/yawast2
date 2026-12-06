package cli

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/cobra"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/mcpserver"
	"github.com/adcaudill/yawast2/internal/scan"
)

func newMCPCmd() *cobra.Command {
	var allow []string
	var maxLevel string
	var maxScans int
	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "Serve yawast to AI agents over the Model Context Protocol (stdio)",
		Long: "Runs an MCP server on stdin and stdout, for MCP clients such as Claude Code, Claude Desktop, or\n" +
			"an IDE. Agents can list checks, rules, and options, run scans (from one check against one\n" +
			"parameter, to a full scan), and read the results.\n\n" +
			"Agents choose targets, checks, and per-scan options; the flags below are fixed for every scan\n" +
			"they run. Options that read local files or URLs, choose executables, set the proxy, or set the\n" +
			"request rate can only be set here. Signing in (--login-user) is not available to agents.",
		Example: `  yawast mcp
  yawast mcp --allow-target '*.staging.example.com' --allow-target 10.0.0.0/8 --max-level safe
  yawast mcp --proxy http://127.0.0.1:8080 --rate 5

  # Claude Code:
  claude mcp add yawast -- yawast mcp --allow-target '*.example.test'`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			level, err := engine.ParseIntrusiveness(maxLevel)
			if err != nil {
				return usageErr(fmt.Errorf("--max-level: %w", err))
			}
			if level >= engine.Dangerous {
				return usageErr(errors.New("--max-level: dangerous checks are not available to agents"))
			}
			if maxScans < 1 {
				return usageErr(errors.New("--max-scans must be at least 1"))
			}
			defaults, err := scan.FromFlags(cmd.Flags(), true)
			if err != nil {
				return usageErr(err)
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			pol := scan.Policy{Allow: allow, MaxLevel: &level}
			srv, err := mcpserver.New(ctx, mcpserver.Config{Defaults: defaults, Policy: pol, MaxScans: maxScans})
			if err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			if err := srv.Run(ctx, &mcp.StdioTransport{}); err != nil && ctx.Err() == nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringArrayVar(&allow, "allow-target", nil,
		"targets agents may scan: host name patterns (such as '*.staging.example.com') or IP networks (10.0.0.0/8); "+
			"repeatable (default: any target)")
	f.StringVar(&maxLevel, "max-level", "intrusive", "the highest --level agents may use: passive, safe, or intrusive (dangerous is never available to agents)")
	f.IntVar(&maxScans, "max-scans", 2, "how many scans may run at once")
	scan.AddFlags(f, "", func(o scan.Option) bool { return o.Access != scan.CLIOnly })
	return cmd
}
