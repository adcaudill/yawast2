package cli

import (
	"github.com/spf13/cobra"

	"github.com/adcaudill/yawast2/internal/scan"
)

func newSSHCmd(g *globalOpts) *cobra.Command {
	o := &selectionOpts{}
	cmd := &cobra.Command{
		Use:   "ssh <host[:port]>",
		Short: "Check an SSH server: its software, known vulnerabilities, algorithms, and host keys",
		Long: "Connects to an SSH server (port 22 unless given) without signing in, and reports what it shows: its\n" +
			"software and version with the known vulnerabilities of that version, the key exchange, cipher, MAC, and\n" +
			"host key algorithms it offers (weak ones, and Terrapin), its host keys (weak, Debian, ROCA), the ways it\n" +
			"lets a user sign in, and whether the host's SSHFP records in DNS match its keys.",
		Example: `  yawast ssh bastion.example.com
  yawast ssh git.example.com:2222
  yawast ssh 192.0.2.10 --format json`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(cmd, g, o, scan.SSH, args)
		},
	}
	addScanFlags(cmd.Flags(), o, scan.SSH)
	return cmd
}
