package auth_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// teamApp has four accounts, signed in by cookie: alice and bob (users,
// each with orders any signed-in account is served), carol (a guest), and
// root (an administrator, whose menu links /admin/users, served to anyone
// signed in, and /admin/audit, which checks the role).
func teamApp(t *testing.T) *httptest.Server {
	t.Helper()
	orders := map[string]string{"101": "alice", "102": "alice", "201": "bob", "202": "bob"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Cookie("sid")
		user := ""
		if c != nil {
			user = map[string]string{"sa": "alice", "sb": "bob", "sc": "carol", "sr": "root"}[c.Value]
		}
		if user == "" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		page := func(body string) {
			w.Header().Set("Content-Type", "text/html")
			menu := `<a href="/orders">Orders</a> <a href="/help">Help</a>`
			if user == "root" {
				menu += ` <a href="/admin/users">Users</a> <a href="/admin/audit">Audit log</a>`
			}
			fmt.Fprintf(w, "<html><body><nav>Signed in as %s %s</nav><main>%s</main></body></html>", user, menu, body) //nolint:gosec // a test server
		}
		switch p := r.URL.Path; {
		case p == "/" || p == "/help":
			page("<h1>Team</h1><p>Welcome to the team site, with its help and its order list for each account.</p>")
		case p == "/orders":
			var ids []string
			for id, o := range orders {
				if o == user || user == "root" {
					ids = append(ids, id)
				}
			}
			sort.Strings(ids)
			var links string
			for _, id := range ids {
				links += `<li><a href="/orders/` + id + `">Order ` + id + `</a></li>`
			}
			page("<h1>Orders</h1><ul>" + links + "</ul>")
		case strings.HasPrefix(p, "/orders/"):
			id := strings.TrimPrefix(p, "/orders/")
			if orders[id] == "" {
				http.NotFound(w, r)
				return
			}
			page("<h1>Order " + id + "</h1><p>Ship to 12 Example Street, three boxes of lamps.</p>") // any signed-in account: an IDOR
		case p == "/admin/users":
			page("<h1>Users</h1><ul><li>alice</li><li>bob</li><li>carol</li><li>root</li></ul>") // no role check
		case p == "/admin/audit":
			if user != "root" {
				http.Error(w, "administrators only", http.StatusForbidden)
				return
			}
			page("<h1>Audit log</h1><p>root signed in.</p>")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func cookieAccount(name, sid, role string) *authcfg.Account {
	return &authcfg.Account{Name: name, Cookie: ptr(authcfg.NewSecret("sid=" + sid)), Role: role}
}

// Several accounts: each one's pages are tried as every other account
// with no more access. Peers both ways (bob's orders, which only bob's own
// crawl finds, as alice), the administrator's pages as the users and the
// guest, and never the administrator as a reader.
func TestMultiUser(t *testing.T) {
	srv := teamApp(t)
	accounts := authcfg.Accounts(cookieAccount("alice", "sa", ""), cookieAccount("bob", "sb", ""),
		cookieAccount("carol", "sc", authcfg.RoleGuest), cookieAccount("root", "sr", authcfg.RoleAdmin))
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{Auth: accounts},
		recon.Root{}, auth.Login{}, discovery.Crawl{MaxPages: 30}, auth.CrossAccount{})
	got := map[string]bool{}
	for _, f := range enginetest.Find(rep, "auth.access.idor") {
		d := f.Evidence.Data
		path := f.Location.URL[strings.Index(f.Location.URL[8:], "/")+8:]
		got[d["owner"]+">"+d["reader"]+" "+path] = true
		for _, r := range strings.Split(d["readers"], ", ") {
			if name, _, ok := strings.Cut(r, " ("); ok {
				got[d["owner"]+">"+name+" "+path] = true
			}
		}
		if d["owner"] == "root" && d["escalation"] != "vertical" {
			t.Errorf("not marked vertical: %v", d)
		}
	}
	for _, want := range []string{
		"alice>bob /orders/101", "bob>alice /orders/201", // peers, both ways
		"root>alice /admin/users", "root>carol /admin/users", // vertical
	} {
		if !got[want] {
			t.Errorf("missing %s", want)
		}
	}
	for k := range got {
		switch {
		case strings.Contains(k, ">root "):
			t.Errorf("the administrator as a reader: %s", k)
		case strings.Contains(k, "/admin/audit"):
			t.Errorf("a page that checks the role: %s", k)
		case strings.HasPrefix(k, "carol>"):
			t.Errorf("the guest as an owner of someone's pages: %s", k)
		}
	}
	if t.Failed() {
		t.Logf("findings: %v\nnotes: %s", got, notes(rep))
	}
}
