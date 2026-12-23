package ldapi

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strings"
	"sync/atomic"
	"testing"
	"unicode"

	"github.com/adcaudill/xenon"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
)

// TestXenon tests xenon's LDAP pages: a search showing filter errors, a
// profile hiding them, and a sign-in saying whether it found the account,
// and their safe twins.
func TestXenon(t *testing.T) {
	srv := httptest.NewServer(xenon.New(xenon.Options{}))
	t.Cleanup(srv.Close)
	var pts []inject.Point
	for _, prefix := range []string{"", "/safe"} {
		for _, p := range []string{"/directory/people?q=and", "/directory/profile?uid=alice"} {
			u, _ := url.Parse(srv.URL + prefix + p)
			pts = append(pts, inject.FromURL(u, "test")...)
		}
		u, _ := url.Parse(srv.URL + prefix + "/directory/login")
		pts = append(pts, inject.FromRequest("POST", u, "application/x-www-form-urlencoded", "username=&password=", nil, "test")...)
	}
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, enginetest.Seed{Points: pts}, Check{})
	got := map[string]string{}
	for _, f := range rep.Findings {
		u, _ := url.Parse(f.Location.URL)
		got[u.Path+" "+f.Location.Parameter] = f.Confidence.String() + " " + f.Evidence.Data["technique"]
	}
	want := map[string]string{
		"/directory/people q":       "certain filter error",
		"/directory/profile uid":    "certain escape and wildcard",
		"/directory/login username": "certain condition",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

// TestNotLDAP: lookups that aren't LDAP filters, however they treat "*",
// and a firewall refusing parentheses.
func TestNotLDAP(t *testing.T) {
	people := map[string]string{"alice": "Alice Anderson", "bob": "Bob Brown"}
	page := func(w http.ResponseWriter, names []string) {
		if len(names) == 0 {
			fmt.Fprint(w, "<html><body><p>No such person.</p></body></html>")
			return
		}
		fmt.Fprint(w, "<html><body><p>"+strings.Join(names, ", ")+"</p></body></html>")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/exact", func(w http.ResponseWriter, r *http.Request) { // a map lookup
		var names []string
		if n, ok := people[r.URL.Query().Get("uid")]; ok {
			names = append(names, n)
		}
		page(w, names)
	})
	mux.HandleFunc("/glob", func(w http.ResponseWriter, r *http.Request) { // shell-style patterns
		var names []string
		for uid, n := range people {
			if ok, _ := path.Match(r.URL.Query().Get("uid"), uid); ok {
				names = append(names, n)
			}
		}
		page(w, names)
	})
	mux.HandleFunc("/waf", func(w http.ResponseWriter, r *http.Request) { // refuses ")(", else exact
		if strings.Contains(r.URL.Query().Get("uid"), ")(") {
			http.Error(w, "Request blocked", http.StatusForbidden)
			return
		}
		var names []string
		if n, ok := people[r.URL.Query().Get("uid")]; ok {
			names = append(names, n)
		}
		page(w, names)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	var pts []inject.Point
	for _, p := range []string{"/exact", "/glob", "/waf"} {
		u, _ := url.Parse(srv.URL + p + "?uid=alice")
		pts = append(pts, inject.FromURL(u, "test")...)
	}
	settings := engine.Settings{Usernames: []string{"bob"}}
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, settings, enginetest.Seed{Points: pts}, Check{})
	for _, f := range rep.Findings {
		t.Errorf("found at %s: %v", f.Location.URL, f.Evidence.Data)
	}
}

// TestFullTextSearchNotLDAP: a search whose words match by prefix, which
// "!" excludes from (BookStack's term): ")(objectClass=*" finds what the
// value does and ")(!(objectClass=*)" nothing, but so does a condition on
// an attribute no entry has: words, not a filter.
func TestFullTextSearchNotLDAP(t *testing.T) {
	entries := []string{"alpha", "apple", "banana"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("term")
		fmt.Fprint(w, "<ul>")
		if !strings.Contains(q, "!") {
			for _, e := range entries {
				for _, tok := range strings.FieldsFunc(q, func(c rune) bool { return !unicode.IsLetter(c) }) {
					if strings.HasPrefix(e, strings.ToLower(tok)) {
						fmt.Fprintf(w, "<li>%s</li>", e)
						break
					}
				}
			}
		}
		fmt.Fprint(w, "</ul>")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/search?term=alpha")
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, enginetest.Seed{Points: inject.FromURL(u, "test")}, Check{})
	if len(rep.Findings) != 0 {
		t.Errorf("findings: %v", enginetest.RuleIDs(rep))
	}
}

// TestChanceNotLDAP: a page that shows the last value anyone sent it, while
// another check sends its own, may answer the first conditions as a filter
// would; not the ones after, in no order.
func TestChanceNotLDAP(t *testing.T) {
	var conditions atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("user")
		shown := "Array"
		if q != "alice" {
			shown = ""
		}
		if strings.Contains(q, "(objectClass=") && (conditions.Add(1) > 4 || !strings.Contains(q, "!")) {
			shown = "Array"
		}
		_, _ = fmt.Fprintf(w, "<html><body><p>Favorites of %s</p></body></html>", shown)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/?user=alice")
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, enginetest.Seed{Points: inject.FromURL(u, "test")}, Check{})
	if len(rep.Findings) != 0 {
		t.Errorf("findings: %v", enginetest.RuleIDs(rep))
	}
	if conditions.Load() < 5 {
		t.Errorf("%d conditions sent: the test shows nothing", conditions.Load())
	}
}
