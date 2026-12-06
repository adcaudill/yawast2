package apps

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(TomcatManagerPassword{}) }

const ruleTomcatWeakPassword = "app.tomcat.manager-password" //nolint:gosec // a rule ID, not a credential

// maxTomcatFailures bounds the failed attempts per username, below the
// LockOutRealm's default of five.
const maxTomcatFailures = 4

// tomcatCredentials are default and documented example accounts, at most
// four per username: Tomcat's default LockOutRealm locks a user after five
// failures in five minutes, and the scan must not lock out real accounts.
var tomcatCredentials = []struct{ user, pass string }{
	{"tomcat", "tomcat"},
	{"tomcat", "s3cret"}, // the example in Tomcat's documentation and tomcat-users.xml
	{"tomcat", "password"},
	{"tomcat", ""},
	{"admin", "admin"},
	{"admin", "password"},
	{"admin", "tomcat"},
	{"admin", ""},
	{"manager", "manager"},
	{"role1", "role1"},
	{"both", "tomcat"},
}

// tomcatConsoles are the Manager and Host Manager HTML interfaces, and the
// text in their pages once logged in.
var tomcatConsoles = []struct{ path, loggedIn string }{
	{"/manager/html", "Tomcat Web Application Manager"},
	{"/host-manager/html", "Tomcat Virtual Host Manager"},
}

// TomcatManagerPassword tries default and example credentials on Tomcat
// Manager and Host Manager consoles that ask for a login. It is intrusive:
// it makes login attempts (at most four per username, below Tomcat's
// lockout threshold) and stops at the first that works.
type TomcatManagerPassword struct{}

func (TomcatManagerPassword) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.tomcat.manager-password",
		Name: "Tomcat Manager default credentials",
		Description: "Tries default and example credentials (at most four per username) on Tomcat Manager " +
			"and Host Manager logins.",
		Phase:         engine.PhaseActive,
		Requires:      []engine.Requirement{stack.Needs(stack.Language, "java")},
		Intrusiveness: engine.Intrusive,
		Tags:          []string{"apps", "tomcat", "auth"},
		Rules:         []string{ruleTomcatWeakPassword},
	}
}

// isTomcatLogin reports whether ex is a Tomcat console asking for Basic
// credentials (not some other site's login at the same path).
func isTomcatLogin(ex *httpx.Exchange) bool {
	if ex.Response.StatusCode != http.StatusUnauthorized {
		return false
	}
	auth := strings.ToLower(ex.Response.Header.Get("WWW-Authenticate"))
	return strings.HasPrefix(auth, "basic") &&
		(strings.Contains(auth, "tomcat") || strings.Contains(string(ex.Body), "tomcat-users.xml"))
}

func (TomcatManagerPassword) Run(ctx context.Context, env *engine.Env) error {
	origin := &url.URL{Scheme: env.Target.Scheme, Host: env.Target.Host}
	// The consoles share Tomcat's realm and its LockOutRealm: failures are
	// counted per username across both, and a credential that failed on one
	// isn't tried on the other.
	failures := map[string]int{}
	failed := map[string]bool{}
	for _, console := range tomcatConsoles {
		target := origin.ResolveReference(&url.URL{Path: console.path}).String()
		ex, err := env.HTTP.Get(ctx, target)
		if err != nil || !isTomcatLogin(ex) {
			continue
		}
		for _, c := range tomcatCredentials {
			if err := ctx.Err(); err != nil {
				return err
			}
			if failed[c.user+":"+c.pass] || failures[c.user] >= maxTomcatFailures {
				continue
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
			if err != nil {
				return err
			}
			req.SetBasicAuth(c.user, c.pass)
			res, err := env.HTTP.Do(req)
			if err != nil {
				continue
			}
			if res.Response.StatusCode == http.StatusUnauthorized {
				failures[c.user]++
				failed[c.user+":"+c.pass] = true
			}
			if res.Response.StatusCode == http.StatusOK && strings.Contains(string(res.Body), console.loggedIn) {
				emit(env, ruleTomcatWeakPassword, res, finding.ConfidenceCertain, console.loggedIn,
					map[string]string{"username": c.user, "password": c.pass, "console": console.path})
				break
			}
		}
	}
	return nil
}
