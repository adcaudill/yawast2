package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	authcheck "github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/scan"
)

func newAuthCmd(g *globalOpts) *cobra.Command {
	cmd := &cobra.Command{Use: "auth", Short: "Set up the accounts scans sign in as"}
	passkey := &cobra.Command{Use: "passkey", Short: "Passkeys for signing in"}
	passkey.AddCommand(newPasskeyRegisterCmd(g))
	cmd.AddCommand(passkey)
	return cmd
}

func newPasskeyRegisterCmd(g *globalOpts) *cobra.Command {
	var out, name, config string
	var force bool
	cmd := &cobra.Command{
		Use:   "register <page>",
		Short: "Add a passkey to an account, for scans to sign in with",
		Long: "Signs in as the account (--login-user and --login-password, --login-1password, or the first account in\n" +
			"--config's auth section), opens <page>, the site's page where the account adds passkeys or security\n" +
			"keys, presses its control to add one, and saves the passkey Chrome's virtual authenticator creates\n" +
			"to --out. That file is a secret, like a password: it signs in as the account.\n\n" +
			"Then sign in with it: an account with passkey: {credential: {file: <out>}}.",
		Example: `  YAWAST_LOGIN_PASSWORD='…' yawast auth passkey register https://app.example.com/settings/security \
    --login-user alice --out alice.passkey.json`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if out == "" {
				return usageErr(errors.New("--out names the file to save the passkey in"))
			}
			if _, err := os.Stat(out); err == nil && !force {
				return usageErr(fmt.Errorf("%s exists (--force replaces it)", out))
			}
			page, err := url.Parse(args[0])
			if err != nil || (page.Scheme != "http" && page.Scheme != "https") || page.Host == "" {
				return usageErr(errors.New("<page> is the URL of the page where the account adds passkeys"))
			}
			var accounts *auth.Config
			if config != "" {
				fc, err := applyConfig(cmd.Flags(), config)
				if err != nil {
					return usageErr(err)
				}
				accounts = fc.auth
			}
			opts, err := scan.FromFlags(cmd.Flags(), true)
			if err != nil {
				return usageErr(err)
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			plan, err := scan.Prepare(ctx, scan.Request{Mode: scan.Web, Target: page.String(), Checks: []string{"auth.login"},
				Level: "passive", Options: opts, Auth: accounts, Log: g.logger(cmd.ErrOrStderr())}, scan.Policy{})
			if err != nil {
				return usageErr(err)
			}
			defer plan.Close()
			acct := plan.Config.Settings.Auth.Primary()
			if acct == nil || !acct.Browser() {
				return usageErr(errors.New("give an account that signs in through the browser: --login-user, --login-1password, or a form account in --config"))
			}
			var key *auth.PasskeyKey
			var failed error
			plan.Config.Checks = append(plan.Config.Checks, authcheck.RegisterPasskey{Page: page.String(), Name: name,
				Done: func(k *auth.PasskeyKey, err error) { key, failed = k, err }})
			rep, err := plan.Run(ctx, nil)
			if err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			if key == nil {
				if failed == nil {
					failed = errors.New("no passkey was created")
				}
				for _, c := range rep.Checks {
					if c.ID == "auth.login" {
						for _, n := range c.Notes {
							fmt.Fprintln(cmd.ErrOrStderr(), "note (auth.login):", n)
						}
					}
				}
				return &ExitError{Code: ExitFailure, Err: fmt.Errorf("registering a passkey: %w", failed)}
			}
			f := key.File()
			f.Site, f.Created = page.String(), time.Now().UTC().Format(time.RFC3339)
			b, err := json.MarshalIndent(f, "", "  ") //nolint:gosec // the passkey file the user asked for, written 0600
			if err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			if err := os.WriteFile(out, append(b, '\n'), 0o600); err != nil {
				return &ExitError{Code: ExitFailure, Err: err}
			}
			who := key.UserName
			if who == "" {
				who = acct.User()
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Saved a passkey for %s on %s to %s (a secret: it signs in as the account).\n"+
				"Sign in with it:\n\nauth:\n  accounts:\n    - name: %s\n      passkey: {credential: {file: %s}, user: %s}\n",
				who, key.RPID, out, acct.Name, out, who)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&out, "out", "", "the file to save the passkey in (created readable only by you)")
	f.StringVar(&name, "name", "yawast", "the passkey's name, if the site asks for one")
	f.StringVar(&config, "config", "", "read settings and the account (its auth section's first account) from a YAML file")
	f.BoolVar(&force, "force", false, "replace --out if it exists")
	scan.AddFlags(f, scan.Web, nil)
	return cmd
}
