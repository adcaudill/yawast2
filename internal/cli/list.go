package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/rules"
)

func newChecksCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "checks", Short: "Inspect available checks"}
	var asJSON bool
	list := &cobra.Command{
		Use:   "list",
		Short: "List available checks",
		RunE: func(cmd *cobra.Command, _ []string) error {
			var metas []engine.Meta
			for _, c := range engine.Registered() {
				metas = append(metas, c.Meta())
			}
			w := cmd.OutOrStdout()
			if asJSON {
				return writeJSON(w, metas)
			}
			tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tPHASE\tLEVEL\tDEFAULT\tTAGS\tNAME")
			for _, m := range metas {
				def := "on"
				if m.OptIn {
					def = "off (--enable)"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", m.ID, m.Phase, m.Intrusiveness, def, strings.Join(m.Tags, ","), m.Name)
			}
			return tw.Flush()
		},
	}
	list.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	cmd.AddCommand(list)
	return cmd
}

func newRulesCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "rules", Short: "Inspect the rule catalog"}
	var asJSON bool
	list := &cobra.Command{
		Use:   "list",
		Short: "List rules (the kinds of findings yawast can report)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cat, err := rules.Default()
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if asJSON {
				return writeJSON(w, cat.All())
			}
			tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tSEVERITY\tNAME")
			for _, r := range cat.All() {
				fmt.Fprintf(tw, "%s\t%s\t%s\n", r.ID, r.Severity, r.Name)
			}
			return tw.Flush()
		},
	}
	list.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	cmd.AddCommand(list)
	return cmd
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
