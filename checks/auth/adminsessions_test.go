package auth_test

import (
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/checks/recon"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inbox"
)

func TestAdminSessions(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	cases := []struct {
		name string
		o    lifeOpts
		want []string
	}{
		{"all good", lifeOpts{revoke: "ends", lockEnds: true}, nil},
		{"revoke and lock end nothing", lifeOpts{revoke: "broken"}, []string{"auth.admin.session-revoke-ineffective", "auth.session.kept-after-disable"}},
		{"no revoke", lifeOpts{lockEnds: true}, []string{"auth.admin.no-session-revoke"}},
		{"sets the password", lifeOpts{revoke: "ends", lockEnds: true, adminSetsPW: true}, []string{"auth.admin.sets-user-password"}},
		{"actions in the list's rows", lifeOpts{lockEnds: false, adminRowOnly: true}, []string{"auth.admin.no-session-revoke", "auth.session.kept-after-disable"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			box, port := mailLab(t)
			srv, app := newLifeApp(t, box, c.o)
			cfg := &authcfg.Inbox{Address: "scan@example.com", Wait: 10 * time.Second,
				IMAP: &authcfg.MailServer{Host: "127.0.0.1", Port: port, User: "scan@example.com", Password: authcfg.NewSecret("inbox-pass-1"), TLS: authcfg.MailTLSNone}}
			in, err := inbox.New(cfg, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(in.Close)
			accounts := &authcfg.Config{Inbox: cfg, Register: &authcfg.Register{Count: 1}, Accounts: []*authcfg.Account{{Name: "admin", Role: authcfg.RoleAdmin,
				Form: &authcfg.Form{User: lifeAdmin, Password: authcfg.NewSecret(lifeAdminPW), URL: srv.URL + "/login"}}}}
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{Browsers: passkeyPool(t), Auth: accounts, Inbox: in},
				recon.Root{}, auth.Login{}, auth.AdminSessions{})
			var got []string
			for _, id := range enginetest.RuleIDs(rep) {
				if strings.HasPrefix(id, "auth.admin.") || id == "auth.session.kept-after-disable" {
					got = append(got, id)
				}
			}
			sort.Strings(got)
			if strings.Join(got, " ") != strings.Join(c.want, " ") {
				t.Errorf("rules %v, want %v\nnotes: %s", got, c.want, notes(rep))
			}
			// Only the account registered for the test was locked.
			app.mu.Lock()
			defer app.mu.Unlock()
			locked := 0
			for _, u := range app.users {
				if u.gone {
					locked++
					if u.admin {
						t.Error("the administrator was locked")
					}
				}
			}
			if locked != 1 {
				t.Errorf("%d accounts locked, want 1\nnotes: %s", locked, notes(rep))
			}
		})
	}
}
