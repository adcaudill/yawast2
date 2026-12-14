// Package integration runs full scans against xenon, a test application that
// simulates real vulnerabilities safely (https://github.com/adcaudill/xenon).
//
// By default xenon runs in-process over HTTP and HTTPS. Set XENON_URL to scan
// an external instance instead (e.g. the Docker image).
package integration

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/xenon"
	"go.yaml.in/yaml/v3"

	_ "github.com/adcaudill/yawast2/checks/all"
	"github.com/adcaudill/yawast2/checks/apps"
	"github.com/adcaudill/yawast2/checks/auth"
	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/code"
	"github.com/adcaudill/yawast2/checks/inject/dom"
	"github.com/adcaudill/yawast2/checks/inject/nosqli"
	"github.com/adcaudill/yawast2/checks/inject/sqli"
	"github.com/adcaudill/yawast2/checks/inject/ssrf"
	"github.com/adcaudill/yawast2/checks/inject/ssti"
	"github.com/adcaudill/yawast2/checks/inject/xss"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/checks/web"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

type matcher struct {
	Scenario string `yaml:"scenario"`
	// Observation, Subject, and Value match an observation instead of a
	// finding. A Subject starting with "/" matches the URL path.
	Observation string            `yaml:"observation"`
	Subject     string            `yaml:"subject"`
	Value       string            `yaml:"value"`
	Rule        string            `yaml:"rule"`
	Path        string            `yaml:"path"`
	Method      string            `yaml:"method"`
	Parameter   string            `yaml:"parameter"`
	Key         string            `yaml:"key"`
	Scheme      string            `yaml:"scheme"`
	Data        map[string]string `yaml:"data"`
	// Browser marks results that need a headless browser (rendering): when
	// none is installed they are allowed rather than expected.
	Browser bool `yaml:"browser"`
	// Login marks results only a signed-in scan reaches: they are checked
	// by TestXenonAuthenticated, not the anonymous scans.
	Login bool `yaml:"login"`
	// Test names the test that checks the result, for results that need a
	// setup of their own (a sign-in page, a token): the full scans skip it.
	Test string `yaml:"test"`
}

func (m matcher) appliesTo(scheme string) bool { return m.Scheme == "" || m.Scheme == scheme }

func (m matcher) matches(f finding.Finding) bool {
	if m.Observation != "" || m.Rule != f.RuleID {
		return false
	}
	if m.Path != "" {
		u, err := url.Parse(f.Location.URL)
		if err != nil || u.Path != m.Path {
			return false
		}
	}
	for k, v := range m.Data {
		if f.Evidence.Data[k] != v {
			return false
		}
	}
	return (m.Method == "" || strings.EqualFold(m.Method, f.Location.Method)) &&
		(m.Parameter == "" || m.Parameter == f.Location.Parameter) &&
		(m.Key == "" || m.Key == f.Key)
}

func (m matcher) matchesObservation(o finding.Observation) bool {
	if m.Observation == "" || m.Observation != o.Kind || (m.Value != "" && m.Value != o.Value) {
		return false
	}
	if m.Subject != "" {
		subject := o.Subject
		if strings.HasPrefix(m.Subject, "/") {
			if u, err := url.Parse(o.Subject); err == nil {
				subject = u.Path
			}
		}
		if subject != m.Subject {
			return false
		}
	}
	for k, v := range m.Data {
		if o.Data[k] != v {
			return false
		}
	}
	return true
}

func (m matcher) String() string {
	if m.Observation != "" {
		return fmt.Sprintf("observation %s %s %s data=%v (scenario %s)", m.Observation, m.Subject, m.Value, m.Data, m.Scenario)
	}
	return fmt.Sprintf("%s %s %s param=%q key=%q data=%v (scenario %s)", m.Rule, m.Method, m.Path, m.Parameter, m.Key, m.Data, m.Scenario)
}

type expectations struct {
	Expected []matcher `yaml:"expected"`
	Allowed  []matcher `yaml:"allowed"`
	Pending  []struct {
		Scenario string `yaml:"scenario"`
		Note     string `yaml:"note"`
	} `yaml:"pending"`
}

func load(t *testing.T) expectations {
	t.Helper()
	data, err := os.ReadFile("testdata/xenon.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var exp expectations
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&exp); err != nil {
		t.Fatal(err)
	}
	return exp
}

// TestScenarioCoverage requires every vulnerable xenon scenario to be either
// detected (expected) or explicitly tracked as pending.
func TestScenarioCoverage(t *testing.T) {
	exp := load(t)
	known := map[string]bool{}
	for _, s := range xenon.Scenarios() {
		known[s.ID] = true
	}
	tracked := map[string]bool{}
	for _, m := range exp.Expected {
		tracked[m.Scenario] = true
	}
	for _, p := range exp.Pending {
		if tracked[p.Scenario] {
			t.Errorf("scenario %s is both expected and pending", p.Scenario)
		}
		tracked[p.Scenario] = true
	}
	for id := range tracked {
		if id != "" && !known[id] {
			t.Errorf("xenon.yaml references unknown scenario %q", id)
		}
	}
	for _, s := range xenon.Scenarios() {
		if s.Vulnerable && !tracked[s.ID] {
			t.Errorf("xenon scenario %s (%s) is neither expected nor pending", s.ID, s.Title)
		}
	}
}

func TestXenon(t *testing.T) {
	exp := load(t)
	if target := os.Getenv("XENON_URL"); target != "" {
		u, err := url.Parse(target)
		if err != nil {
			t.Fatal(err)
		}
		scan(t, exp, target, u.Scheme)
		return
	}

	// Short delays keep the suite fast; timing checks must still tell them apart.
	// 300ms: under -race on a shared CI runner, with the whole scan's
	// requests in flight, a control request can take 100ms longer than the
	// rest, and the timing check (rightly) needs every known-user sample
	// slower than every control.
	h := xenon.New(xenon.Options{TimingDelay: 300 * time.Millisecond, MaxSleep: 5 * time.Second, Proxy: true})
	t.Run("http", func(t *testing.T) {
		t.Parallel()
		// The request smuggling scenario plays a front end on the raw
		// connection: plain HTTP only.
		srv := httptest.NewUnstartedServer(h)
		srv.Listener = xenon.DesyncListener(srv.Listener, 6*time.Second)
		srv.Start()
		defer srv.Close()
		scan(t, exp, srv.URL, "http")
	})
	t.Run("https", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewTLSServer(h)
		defer srv.Close()
		scan(t, exp, srv.URL, "https")
	})
}

func scan(t *testing.T, exp expectations, target, scheme string) {
	// The browser check loads every page several times in headless Chrome;
	// it has its own tests (checks/inject/dom), so it is left out here.
	checks := slices.DeleteFunc(engine.Registered(), func(c engine.Check) bool { return c.Meta().ID == "inject.dom.browser" })
	// xenon's test account, as an operator would give it: reset forms are
	// tried only with --username accounts.
	rep := enginetest.RunWith(t, target, engine.Intrusive,
		engine.Settings{TimeDelay: time.Second, Usernames: []string{"admin"}}, checks...)

	var expected, allowed []matcher
	haveBrowser := browser.Find("") != ""
	for _, m := range exp.Expected {
		switch {
		case !m.appliesTo(scheme) || m.Login:
		case m.Test != "":
			// Checked by a test of its own; the full scan may find it too.
			allowed = append(allowed, m)
		case m.Browser && !haveBrowser:
			allowed = append(allowed, m)
		default:
			expected = append(expected, m)
		}
	}
	if !haveBrowser {
		t.Log("no Chrome or Chromium: results that need rendering are not required")
	}
	for _, m := range exp.Allowed {
		if m.appliesTo(scheme) {
			allowed = append(allowed, m)
		}
	}

	for _, m := range expected {
		found := false
		for _, f := range rep.Findings {
			if m.matches(f) {
				found = true
				break
			}
		}
		for _, o := range rep.Observations {
			if m.matchesObservation(o) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing expected result: %s", m)
		}
	}

	for _, f := range rep.Findings {
		ok := false
		for _, m := range append(append([]matcher{}, expected...), allowed...) {
			if m.matches(f) {
				ok = true
				break
			}
		}
		if !ok {
			t.Errorf("unexpected finding (false positive?): %s %s %s param=%q key=%q data=%v",
				f.RuleID, f.Location.Method, f.Location.URL, f.Location.Parameter, f.Key, f.Evidence.Data)
		}
	}
	// Observations are informational: unexpected ones are not failures.
	t.Logf("%d findings, %d observations, %d requests; %d xenon scenarios pending detection",
		len(rep.Findings), len(rep.Observations), rep.Stats.Requests, len(exp.Pending))
}

// TestXenonAuthenticated signs in to xenon (as admin) and checks that the
// results only a signed-in scan reaches are found, and nothing on their
// safe twins.
func TestXenonAuthenticated(t *testing.T) {
	if os.Getenv("XENON_URL") != "" {
		t.Skip("in-process only")
	}
	pool := browser.NewPool(browser.Config{})
	t.Cleanup(pool.Close)
	if !pool.Available() {
		t.Skip("signing in needs Chrome or Chromium")
	}
	exp := load(t)
	// Once with sessions that last, and once with sessions that end every 20
	// members-area requests (scenario session-expiry): yawast must sign in
	// again and still find what only a signed-in scan reaches.
	for _, life := range []int{0, 20} {
		t.Run(fmt.Sprintf("session-requests=%d", life), func(t *testing.T) {
			srv := httptest.NewServer(xenon.New(xenon.Options{TimingDelay: 100 * time.Millisecond, MaxSleep: 5 * time.Second, SessionRequests: life}))
			defer srv.Close()
			settings := engine.Settings{TimeDelay: time.Second, Browsers: pool, Auth: authcfg.Accounts(authcfg.FormLogin("admin", "admin123", ""), authcfg.FormLogin("test@example.com", "test", ""))}
			rep := enginetest.RunWith(t, srv.URL, engine.Intrusive, settings,
				recon.Root{}, auth.Login{}, discovery.Crawl{}, discovery.Render{}, sqli.Check{}, xss.Stored{}, auth.PasswordReturned{},
				auth.CrossAccount{}, auth.AnonymousAccess{}, auth.MassAssignment{})
			if s := enginetest.Observations(rep, "auth.session"); len(s) != 1 {
				t.Fatalf("not signed in: %+v", rep.Checks)
			}
			// The site administration's actions and settings (a CMS's
			// wp-admin) are left alone: xenon records any carried out.
			if r, err := http.Get(srv.URL + "/__xenon/changes"); err == nil {
				b, _ := io.ReadAll(r.Body)
				_ = r.Body.Close()
				if strings.TrimSpace(string(b)) != "[]" {
					t.Errorf("the scan changed the site's administration: %s", b)
				}
			} else {
				t.Error(err)
			}
			for _, m := range exp.Expected {
				if !m.Login || m.Test != "" {
					continue
				}
				found := false
				for _, f := range rep.Findings {
					found = found || m.matches(f)
				}
				if !found {
					t.Errorf("missing expected result: %s", m)
				}
			}
			for _, f := range rep.Findings {
				if u, err := url.Parse(f.Location.URL); err == nil && strings.HasPrefix(u.Path, "/safe/members/") {
					t.Errorf("false positive on a safe twin: %s %s", f.RuleID, f.Location.URL)
				}
			}
			var notes []string
			for _, c := range rep.Checks {
				if c.ID == "auth.login" {
					notes = c.Notes
				}
			}
			restored := len(notes) > 0 && strings.Contains(notes[0], "signed in again")
			if life > 0 && (!restored || rep.Incomplete != "") {
				t.Errorf("session not restored: notes %v, incomplete %q", notes, rep.Incomplete)
			}
			if life == 0 && len(notes) > 0 {
				t.Errorf("a session that lasts was reported lost: %v", notes)
			}
		})
	}
}

// TestXenonSPAUserEnum scans xenon's single-page app on its own. Its
// sign-in shares xenon's accounts with /login, and user enumeration submits
// each username at most four times in a scan (below common lockout limits),
// so the full scan spends them on /login first: an application of its own
// gets a scan of its own.
func TestXenonSPAUserEnum(t *testing.T) {
	if os.Getenv("XENON_URL") != "" {
		t.Skip("in-process only")
	}
	pool := browser.NewPool(browser.Config{})
	t.Cleanup(pool.Close)
	if !pool.Available() {
		t.Skip("rendering the app needs Chrome or Chromium")
	}
	srv := httptest.NewServer(xenon.New(xenon.Options{TimingDelay: 100 * time.Millisecond}))
	defer srv.Close()
	rep := enginetest.RunWith(t, srv.URL+"/spa/", engine.Intrusive, engine.Settings{Browsers: pool, Render: "always"},
		recon.Root{}, discovery.Crawl{}, discovery.Render{}, auth.UserEnum{})
	for _, m := range expectedFor(load(t), "TestXenonSPAUserEnum") {
		found := false
		for _, f := range rep.Findings {
			found = found || m.matches(f)
		}
		if !found {
			t.Errorf("missing expected result: %s", m)
		}
	}
	for _, f := range rep.Findings {
		if strings.Contains(f.Location.URL, "/safe/") {
			t.Errorf("false positive on a safe twin: %s %s", f.RuleID, f.Location.URL)
		}
	}
}

// TestXenonMarket scans Xenon Market, a single-page app routed by the
// fragment (modeled on Juice Shop): its routes come from its script's
// router table, its forms' JSON requests from submitting them with the
// requests held, and its account page from the paths its script names.
func TestXenonMarket(t *testing.T) {
	if os.Getenv("XENON_URL") != "" {
		t.Skip("in-process only")
	}
	pool := browser.NewPool(browser.Config{})
	t.Cleanup(pool.Close)
	if !pool.Available() {
		t.Skip("rendering the app needs Chrome or Chromium")
	}
	srv := httptest.NewServer(xenon.New(xenon.Options{TimingDelay: 100 * time.Millisecond}))
	defer srv.Close()
	rep := enginetest.RunWith(t, srv.URL+"/market/", engine.Intrusive, engine.Settings{Browsers: pool, Render: "always", TimeDelay: time.Second},
		recon.Root{}, discovery.Crawl{}, discovery.Render{}, discovery.PathParams{},
		sqli.Check{}, nosqli.Check{}, code.Check{}, ssti.Check{}, dom.Browser{})
	for _, m := range expectedFor(load(t), "TestXenonMarket") {
		found := false
		for _, f := range rep.Findings {
			found = found || m.matches(f)
		}
		if !found {
			t.Errorf("missing expected result: %s", m)
		}
	}
}

// expectedFor returns the expected results the named test checks.
func expectedFor(exp expectations, test string) []matcher {
	var out []matcher
	for _, m := range exp.Expected {
		if m.Test == test {
			out = append(out, m)
		}
	}
	return out
}

// TestXenonSessions signs in to xenon's portal, whose sign-in keeps the
// session ID and whose sign-out leaves the session valid, and to its safe
// twin, which does neither.
func TestXenonSessions(t *testing.T) {
	if os.Getenv("XENON_URL") != "" {
		t.Skip("in-process only")
	}
	pool := browser.NewPool(browser.Config{})
	t.Cleanup(pool.Close)
	if !pool.Available() {
		t.Skip("signing in needs Chrome or Chromium")
	}
	want := expectedFor(load(t), "TestXenonSessions")
	if len(want) == 0 {
		t.Fatal("no expectations")
	}
	srv := httptest.NewServer(xenon.New(xenon.Options{TimingDelay: 10 * time.Millisecond}))
	defer srv.Close()
	for _, base := range []string{"/xenon-portal/", "/safe/xenon-portal/"} {
		t.Run(base, func(t *testing.T) {
			settings := engine.Settings{Browsers: pool, Auth: authcfg.Accounts(authcfg.FormLogin("admin", "admin123", base+"login"))}
			rep := enginetest.RunWith(t, srv.URL+base, engine.Safe, settings, recon.Root{}, auth.Login{}, auth.Sessions{})
			if s := enginetest.Observations(rep, "auth.session"); len(s) != 1 {
				t.Fatalf("not signed in: %+v", rep.Checks)
			}
			for _, c := range rep.Checks {
				if c.ID == "auth.sessions" {
					t.Logf("auth.sessions: %s %v", c.Status, c.Notes)
				}
			}
			if strings.HasPrefix(base, "/safe/") {
				for _, f := range rep.Findings {
					// The safe portal keeps its API token in localStorage too
					// (scenario session-storage-cleared clears it at sign-out):
					// a token kept in browser storage is correct for both.
					if f.RuleID == "auth.session.token-in-storage" {
						continue
					}
					t.Errorf("false positive on the safe twin: %s %s", f.RuleID, f.Location.URL)
				}
				return
			}
			for _, m := range want {
				found := false
				for _, f := range rep.Findings {
					found = found || m.matches(f)
				}
				if !found {
					t.Errorf("missing expected result: %s", m)
				}
			}
			if len(rep.Findings) != len(want) {
				t.Errorf("findings: %v", enginetest.RuleIDs(rep))
			}
		})
	}
}

// TestXenonJWT scans xenon's token API with a bearer token from it, as
// --header "Authorization: Bearer ..." would: each endpoint accepts one kind
// of forged token, and the safe twin none.
func TestXenonJWT(t *testing.T) {
	if os.Getenv("XENON_URL") != "" {
		t.Skip("in-process only")
	}
	want := expectedFor(load(t), "TestXenonJWT")
	if len(want) == 0 {
		t.Fatal("no expectations")
	}
	srv := httptest.NewServer(xenon.New(xenon.Options{TimingDelay: 10 * time.Millisecond}))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/xenon-jwt/token")
	if err != nil {
		t.Fatal(err)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	err = json.NewDecoder(resp.Body).Decode(&tok)
	_ = resp.Body.Close()
	if err != nil || tok.AccessToken == "" {
		t.Fatalf("token: %v", err)
	}
	opts := httpx.DefaultOptions()
	opts.Headers = http.Header{"Authorization": {"Bearer " + tok.AccessToken}}
	rep := enginetest.RunWithOptions(t, srv.URL+"/xenon-jwt/", engine.Safe, engine.Settings{}, opts,
		recon.Root{}, discovery.Crawl{}, web.JWTForgery{})
	for _, m := range want {
		found := false
		for _, f := range rep.Findings {
			found = found || m.matches(f)
		}
		if !found {
			t.Errorf("missing expected result: %s", m)
		}
	}
	for _, f := range rep.Findings {
		ok := false
		for _, m := range want {
			ok = ok || m.matches(f)
		}
		if !ok {
			t.Errorf("unexpected finding: %s %s key=%q", f.RuleID, f.Location.URL, f.Key)
		}
	}
}

// TestXenonBlind scans xenon's blind scenarios with an out-of-band session:
// xenon reports the host a payload names (Options.Lookup) as the lookup the
// evaluator it simulates would make, and the session records it as an
// interaction. The safe twins must stay quiet.
func TestXenonBlind(t *testing.T) {
	if os.Getenv("XENON_URL") != "" {
		t.Skip("in-process only")
	}
	want := expectedFor(load(t), "TestXenonBlind")
	if len(want) == 0 {
		t.Fatal("no expectations")
	}
	oobSrv := oobtest.New()
	defer oobSrv.Close()
	srv := httptest.NewServer(xenon.New(xenon.Options{TimingDelay: 10 * time.Millisecond,
		Lookup: func(host string) { oobSrv.HitAll(host, "dns", "192.0.2.9") }}))
	defer srv.Close()
	for _, base := range []string{"/", "/safe/"} {
		t.Run(base, func(t *testing.T) {
			var seeds []inject.Point
			for _, p := range []string{"jobs/greeting?name=World", "mail/welcome?name=Alice"} {
				u, err := url.Parse(srv.URL + base + p)
				if err != nil {
					t.Fatal(err)
				}
				seeds = append(seeds, inject.FromURL(u, "test")...)
			}
			rep := enginetest.RunWith(t, srv.URL+base, engine.Safe,
				engine.Settings{OOB: oobSrv.Session(t), OOBWait: 300 * time.Millisecond},
				enginetest.Seed{Points: seeds}, code.Check{}, ssti.Check{})
			if base == "/safe/" {
				for _, f := range rep.Findings {
					t.Errorf("false positive on the safe twin: %s %s", f.RuleID, f.Location.URL)
				}
				return
			}
			for _, m := range want {
				found := false
				for _, f := range rep.Findings {
					found = found || m.matches(f)
				}
				if !found {
					t.Errorf("missing expected result: %s", m)
				}
			}
			if len(rep.Findings) != len(want) {
				t.Errorf("findings: %v", enginetest.RuleIDs(rep))
			}
		})
	}
}

// TestXenonHeaders scans xenon's out-of-band scenarios beyond injection:
// a CGI page whose client takes the Proxy header as its proxy (httpoxy), a
// link checker fetching the Referer, and a Java search page interpolating
// its query with Commons Text (Text4Shell). xenon reports the
// host each names (Options.Lookup) as the lookup it simulates. The safe
// twins must stay quiet.
func TestXenonHeaders(t *testing.T) {
	if os.Getenv("XENON_URL") != "" {
		t.Skip("in-process only")
	}
	want := expectedFor(load(t), "TestXenonHeaders")
	if len(want) == 0 {
		t.Fatal("no expectations")
	}
	oobSrv := oobtest.New()
	defer oobSrv.Close()
	srv := httptest.NewServer(xenon.New(xenon.Options{TimingDelay: 10 * time.Millisecond,
		Lookup: func(host string) { oobSrv.HitAll(host, "dns", "192.0.2.9") }}))
	defer srv.Close()
	var all []finding.Finding
	for _, page := range []string{"/legacy/rates", "/safe/legacy/rates", "/blog/", "/safe/blog/", "/java/search?q=shoes", "/safe/java/search?q=shoes"} {
		u, err := url.Parse(srv.URL + page)
		if err != nil {
			t.Fatal(err)
		}
		rep := enginetest.RunWith(t, srv.URL+page, engine.Safe,
			engine.Settings{OOB: oobSrv.Session(t), OOBWait: 300 * time.Millisecond},
			recon.Root{}, enginetest.Seed{Points: inject.FromURL(u, "test")}, web.Httpoxy{}, ssrf.Check{}, apps.Text4Shell{})
		for _, f := range rep.Findings {
			if strings.HasPrefix(page, "/safe/") {
				t.Errorf("false positive on the safe twin: %s %s", f.RuleID, f.Location.URL)
			}
		}
		all = append(all, rep.Findings...)
	}
	for _, m := range want {
		found := false
		for _, f := range all {
			found = found || m.matches(f)
		}
		if !found {
			t.Errorf("missing expected result: %s", m)
		}
	}
	if len(all) != len(want) {
		var ids []string
		for _, f := range all {
			ids = append(ids, f.RuleID+" "+f.Location.URL+" "+f.Location.Parameter)
		}
		t.Errorf("findings: %v", ids)
	}
}
