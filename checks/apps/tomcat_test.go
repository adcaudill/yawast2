package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestTomcatCredentialsStayUnderLockout guards the list: Tomcat's default
// LockOutRealm locks a user after five failures.
func TestTomcatCredentialsStayUnderLockout(t *testing.T) {
	per := map[string]int{}
	for _, c := range tomcatCredentials {
		if per[c.user]++; per[c.user] > 4 {
			t.Errorf("%d attempts for %q; at most 4 stay under Tomcat's lockout", per[c.user], c.user)
		}
	}
}

// lockingManager is a Tomcat Manager and Host Manager with LockOutRealm's
// default behavior, shared by both consoles as in Tomcat.
type lockingManager struct {
	user, pass string
	realm      string
	body       string // 401 page; Tomcat's when empty
	mu         sync.Mutex
	failures   map[string]int
	locked     bool
	attempts   atomic.Int32
}

func (m *lockingManager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/manager/html" && r.URL.Path != "/host-manager/html" {
		fmt.Fprint(w, "<html>home</html>")
		return
	}
	u, p, ok := r.BasicAuth()
	if ok {
		m.attempts.Add(1)
		m.mu.Lock()
		switch {
		case m.failures[u] >= 5:
			m.locked = true
		case u == m.user && p == m.pass:
			m.failures[u] = 0
			m.mu.Unlock()
			fmt.Fprint(w, `<html><font size="+2">Tomcat Web Application Manager</font></html>`)
			return
		default:
			m.failures[u]++
		}
		m.mu.Unlock()
	}
	w.Header().Set("WWW-Authenticate", `Basic realm="`+m.realm+`"`)
	w.WriteHeader(http.StatusUnauthorized)
	if m.body != "" {
		fmt.Fprint(w, m.body)
		return
	}
	fmt.Fprint(w, `<h1>401 Unauthorized</h1> ... <tt>conf/tomcat-users.xml</tt>`)
}

func TestTomcatManagerPassword(t *testing.T) {
	run := func(m *lockingManager, level engine.Intrusiveness) map[string]string {
		m.failures = map[string]int{}
		srv := httptest.NewServer(m)
		defer srv.Close()
		rep := enginetest.Run(t, srv.URL+"/", level, recon.Root{}, TomcatManagerPassword{})
		if len(rep.Findings) == 0 {
			return nil
		}
		return rep.Findings[0].Evidence.Data
	}

	m := &lockingManager{user: "admin", pass: "tomcat", realm: "Tomcat Manager Application"}
	if d := run(m, engine.Intrusive); d["username"] != "admin" || d["password"] != "tomcat" || d["console"] != "/manager/html" {
		t.Errorf("weak password not found: %v", d)
	}
	if m.locked {
		t.Error("an account was locked out")
	}

	// Strong password: every attempt fails, none locks an account.
	strong := &lockingManager{user: "tomcat", pass: "a-long-random-password", realm: "Tomcat Manager Application"}
	if d := run(strong, engine.Intrusive); d != nil || strong.locked {
		t.Errorf("strong password: %v, locked=%v", d, strong.locked)
	}

	// Not Tomcat: some other Basic login at the same path gets no attempts.
	other := &lockingManager{user: "tomcat", pass: "tomcat", realm: "Router Admin", body: "Login required"}
	if d := run(other, engine.Intrusive); d != nil || other.attempts.Load() != 0 {
		t.Errorf("non-Tomcat login: %v, %d attempts", d, other.attempts.Load())
	}

	// Below --level intrusive the check is not selected.
	selected, skipped, _ := engine.Selection{MaxIntrusiveness: engine.Safe}.Select([]engine.Check{recon.Root{}, TomcatManagerPassword{}})
	if len(selected) != 1 || len(skipped) != 1 || skipped[0].Meta.ID != "apps.tomcat.manager-password" {
		t.Errorf("selection at safe: run=%d skipped=%v", len(selected), skipped)
	}
}
