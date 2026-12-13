package scan_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/xenon"
	"github.com/spf13/pflag"

	_ "github.com/adcaudill/yawast2/checks/all"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/rules"
	"github.com/adcaudill/yawast2/internal/scan"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func TestFromJSON(t *testing.T) {
	t.Parallel()
	v, err := scan.FromJSON(map[string]any{
		"param": []any{"id"}, "max-pages": 10.0, "time-delay": "2s", "stack": "off", "header": "X-A: 1",
	}, scan.Web)
	if err != nil {
		t.Fatal(err)
	}
	if v.Strings("param")[0] != "id" || v.Int("max-pages") != 10 || v.Duration("time-delay") != 2*time.Second ||
		v.String("stack") != "off" || v.Strings("header")[0] != "X-A: 1" {
		t.Errorf("values: %v", v)
	}
	if v.Int("concurrency") != 4 {
		t.Errorf("default concurrency: %d", v.Int("concurrency"))
	}
	for _, c := range []struct {
		in   map[string]any
		mode scan.Mode
		want string
	}{
		{map[string]any{"proxy": "http://x"}, scan.Web, "set by whoever runs yawast mcp"},
		{map[string]any{"files-wordlist": "/etc/passwd"}, scan.Web, "set by whoever runs yawast mcp"},
		{map[string]any{"login-password": "x"}, scan.Web, "unknown option"},
		{map[string]any{"bogus": 1}, scan.Web, "unknown option"},
		{map[string]any{"starttls": "smtp"}, scan.Web, "does not apply to web scans"},
		{map[string]any{"max-pages": 1.5}, scan.Web, "want an integer"},
		{map[string]any{"stack": "maybe"}, scan.Web, "--stack must be auto or off"},
		{map[string]any{"render": "sometimes"}, scan.Web, "auto, always, or never"},
	} {
		if _, err := scan.FromJSON(c.in, c.mode); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: error %v, want %q", c.in, err, c.want)
		}
	}
}

func TestFlags(t *testing.T) {
	t.Parallel()
	f := pflag.NewFlagSet("x", pflag.ContinueOnError)
	scan.AddFlags(f, scan.TLS, nil)
	if f.Lookup("max-pages") != nil || f.Lookup("starttls") == nil || f.Lookup("rate") == nil {
		t.Fatal("tls flags")
	}
	if err := f.Parse([]string{"--starttls", "smtp", "--timeout", "5s"}); err != nil {
		t.Fatal(err)
	}
	all, err := scan.FromFlags(f, false)
	if err != nil {
		t.Fatal(err)
	}
	if all.String("starttls") != "smtp" || all.Duration("timeout") != 5*time.Second || all.Float("rate") != 20 {
		t.Errorf("values: %v", all)
	}
	changed, _ := scan.FromFlags(f, true)
	if len(changed) != 2 {
		t.Errorf("changed only: %v", changed)
	}
}

func TestPolicy(t *testing.T) {
	t.Parallel()
	p := scan.Policy{Allow: []string{"*.staging.example.com", "example.org", "10.0.0.0/8"}}
	for host, want := range map[string]bool{
		"app.staging.example.com": true, "staging.example.com": false, "example.org": true, "EXAMPLE.ORG.": true,
		"www.example.org": false, "10.1.2.3": true, "11.0.0.1": false, "[::1]": false,
	} {
		if got := p.Allows(host); got != want {
			t.Errorf("%s: %v", host, got)
		}
	}
	if !(scan.Policy{}).Allows("anything.test") {
		t.Error("an empty allowlist allows everything")
	}

	safe := engine.Safe
	_, err := scan.Prepare(context.Background(), scan.Request{Target: "https://other.test/", Checks: []string{"http.headers"}},
		scan.Policy{Allow: []string{"*.example.test"}})
	if err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Errorf("disallowed target: %v", err)
	}
	_, err = scan.Prepare(context.Background(), scan.Request{Target: "https://x.example.test/", Level: "intrusive"},
		scan.Policy{MaxLevel: &safe})
	if err == nil || !strings.Contains(err.Error(), "above this server's maximum") {
		t.Errorf("level cap: %v", err)
	}
}

func run(t *testing.T, req scan.Request) *finding.Report {
	t.Helper()
	plan, err := scan.Prepare(context.Background(), req, scan.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
	rep, err := plan.Run(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func sqliAt(rep *finding.Report) map[string]string {
	got := map[string]string{}
	for _, f := range rep.Findings {
		if strings.HasPrefix(f.RuleID, "inject.sqli") {
			got[f.Location.Parameter] = f.Location.URL
		}
	}
	return got
}

// TestTargetedInjection tests one request's parameters without a crawl.
func TestTargetedInjection(t *testing.T) {
	t.Parallel()
	x := httptest.NewServer(xenon.New(xenon.Options{MaxSleep: 5 * time.Second}))
	defer x.Close()
	quick := scan.Values{"time-delay": time.Second, "rate": 0.0}

	rep := run(t, scan.Request{Target: x.URL + "/product?id=1", Checks: []string{"inject.sqli"}, Options: quick})
	if got := sqliAt(rep); got["id"] == "" {
		t.Errorf("GET /product?id=1: %v", got)
	}
	if rep.Stats.Requests > 100 {
		t.Errorf("a targeted test sent %d requests", rep.Stats.Requests)
	}
	if got := sqliAt(run(t, scan.Request{Target: x.URL + "/safe/product?id=1", Checks: []string{"inject.sqli"}, Options: quick})); len(got) != 0 {
		t.Errorf("safe twin: %v", got)
	}

	// A POST body: its fields are non-idempotent, tested at intrusive.
	post := quick.Merge(scan.Values{"data": "query=widgets"})
	if got := sqliAt(run(t, scan.Request{Target: x.URL + "/search", Checks: []string{"inject.sqli"}, Level: "intrusive", Options: post})); got["query"] == "" {
		t.Errorf("POST /search: %v", got)
	}
	rep = run(t, scan.Request{Target: x.URL + "/search", Checks: []string{"inject.sqli"}, Options: post})
	if got := sqliAt(rep); len(got) != 0 {
		t.Errorf("POST tested at safe: %v", got)
	}

	// --param limits testing to the named parameter.
	only := quick.Merge(scan.Values{"param": []string{"other"}})
	rep = run(t, scan.Request{Target: x.URL + "/product?id=1&other=2", Checks: []string{"inject.sqli"}, Options: only})
	if got := sqliAt(rep); len(got) != 0 {
		t.Errorf("--param other tested id: %v", got)
	}
	only = quick.Merge(scan.Values{"param": []string{"missing"}})
	rep = run(t, scan.Request{Target: x.URL + "/product?id=1", Checks: []string{"inject.sqli"}, Options: only})
	var notes []string
	for _, c := range rep.Checks {
		notes = append(notes, c.Notes...)
	}
	if !strings.Contains(strings.Join(notes, " "), "has no parameter missing") {
		t.Errorf("notes: %v", notes)
	}
}

var greet = regexp.MustCompile(`/greet\b`)

// TestURLScope runs a full scan against xenon with parts of the site
// excluded: no request may reach them, from the crawl or any check.
func TestURLScope(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	hits := map[string]int{}
	x := xenon.New(xenon.Options{MaxSleep: time.Second})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		for _, p := range []string{"/legacy/", "/members/"} {
			if strings.HasPrefix(r.URL.Path, p) {
				hits[p]++
			}
		}
		// As the exclusion matches it: /greet, not /greeting.
		if greet.MatchString(r.URL.Path) {
			hits["/greet"]++
		}
		mu.Unlock()
		x.ServeHTTP(w, r)
	}))
	defer srv.Close()

	opts := scan.Values{"rate": 0.0, "time-delay": time.Second, "exclude-url": []string{"/legacy/", "/members/", `re:/greet\b`}}
	rep := run(t, scan.Request{Target: srv.URL + "/", Checks: []string{"recon.*", "discovery.crawl", "discovery.files", "http.*", "inject.xss"}, Options: opts})
	if len(hits) != 0 {
		t.Errorf("excluded paths were requested: %v", hits)
	}
	if rep.Stats.OutOfScope == 0 {
		t.Error("no request was counted as out of scope")
	}

	// A target outside the scope is refused.
	_, err := scan.Prepare(context.Background(), scan.Request{Target: srv.URL + "/legacy/default.aspx",
		Options: scan.Values{"exclude-url": []string{"/legacy/"}}}, scan.Policy{})
	if err == nil || !strings.Contains(err.Error(), "outside") {
		t.Errorf("excluded target: %v", err)
	}
	// Include patterns: only /api/ (and so not the home page) may be requested.
	_, err = scan.Prepare(context.Background(), scan.Request{Target: srv.URL + "/",
		Options: scan.Values{"include-url": []string{"/api/"}}}, scan.Policy{})
	if err == nil {
		t.Error("a target outside --include-url was accepted")
	}
	if _, err := scan.Prepare(context.Background(), scan.Request{Target: srv.URL + "/", Options: scan.Values{"exclude-url": []string{"admin"}}}, scan.Policy{}); err == nil {
		t.Error("a pattern without / or re: was accepted")
	}
}

// TestSpecFiles tests APIs from description files: an OpenAPI document
// naming a production server (read for the target instead), and a GraphQL
// schema in SDL.
func TestSpecFiles(t *testing.T) {
	t.Parallel()
	x := httptest.NewServer(xenon.New(xenon.Options{MaxSleep: time.Second}))
	defer x.Close()
	dir := t.TempDir()
	spec := dir + "/partner.yaml"
	if err := os.WriteFile(spec, []byte(`openapi: 3.0.0
info: {title: Partner API}
servers: [{url: https://api.production.example.com/partner/v1}]
paths:
  /lookup:
    get:
      parameters: [{name: ref, in: query, required: true, schema: {type: string, example: P-100}}]
`), 0o600); err != nil {
		t.Fatal(err)
	}
	sdl := dir + "/schema.graphql"
	if err := os.WriteFile(sdl, []byte("type Query {\n  product(name: String!): Product\n}\ntype Product { id: ID }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := scan.Values{"rate": 0.0, "time-delay": time.Second, "openapi": []string{spec}, "graphql-schema": sdl}
	rep := run(t, scan.Request{Target: x.URL + "/", Checks: []string{"discovery.openapi", "http.graphql", "inject.sqli"}, Options: opts})
	got := sqliAt(rep)
	if !strings.HasSuffix(strings.Split(got["ref"], "?")[0], "/partner/v1/lookup") || !strings.HasSuffix(got["product.name"], "/graphql") {
		t.Errorf("findings: %v", got)
	}
	var graphql, openapi bool
	for _, o := range rep.Observations {
		graphql = graphql || (o.Kind == "graphql" && o.Value == "schema from --graphql-schema" && o.Data["points"] == "1")
		openapi = openapi || (o.Kind == "openapi" && o.Subject == spec && strings.HasPrefix(o.Data["base"], x.URL))
	}
	if !graphql || !openapi {
		t.Errorf("observations: %+v", rep.Observations)
	}

	bad := dir + "/bad.json"
	_ = os.WriteFile(bad, []byte(`{"not":"a spec"}`), 0o600)
	plan, err := scan.Prepare(context.Background(), scan.Request{Target: x.URL + "/", Checks: []string{"discovery.openapi"},
		Options: scan.Values{"openapi": []string{bad}}}, scan.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
	rep, _ = plan.Run(context.Background(), nil)
	for _, c := range rep.Checks {
		if c.ID == "discovery.openapi" && (c.Status != finding.CheckError || !strings.Contains(c.Reason, "not an OpenAPI")) {
			t.Errorf("bad document: %+v", c)
		}
	}
}

// TestWait starts the target after the scan begins: --wait keeps trying.
func TestWait(t *testing.T) {
	prev := *scan.WaitInterval
	*scan.WaitInterval = 100 * time.Millisecond
	defer func() { *scan.WaitInterval = prev }()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close() // nothing listens yet
	go func() {
		time.Sleep(500 * time.Millisecond)
		l, err := net.Listen("tcp", addr)
		if err != nil {
			return
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("up")) }),
			ReadHeaderTimeout: time.Second}
		t.Cleanup(func() { _ = srv.Close() })
		_ = srv.Serve(l)
	}()
	rep := run(t, scan.Request{Target: "http://" + addr + "/", Checks: []string{"http.headers"}, Options: scan.Values{"wait": 5 * time.Second}})
	if rep.Stats.Requests == 0 {
		t.Error("no requests")
	}

	_, err = scan.Prepare(context.Background(), scan.Request{Target: "http://127.0.0.1:1/", Options: scan.Values{"wait": 300 * time.Millisecond}}, scan.Policy{})
	if err == nil || !strings.Contains(err.Error(), "did not answer within --wait") {
		t.Errorf("never up: %v", err)
	}
}

// TestAppProfile scans xenon with --profile app: no deployment checks or
// findings, the application's findings kept, and notes saying so.
func TestAppProfile(t *testing.T) {
	t.Parallel()
	x := httptest.NewServer(xenon.New(xenon.Options{MaxSleep: time.Second}))
	defer x.Close()
	catalog, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	opts := scan.Values{"time-delay": time.Second, "profile": "app"}
	rep := run(t, scan.Request{Target: x.URL + "/", Checks: []string{"recon.*", "discovery.crawl", "discovery.files", "http.*", "inject.xss"}, Options: opts})
	var notes []string
	for _, c := range rep.Checks {
		notes = append(notes, c.Notes...)
		if c.ID == "http.methods" || c.ID == "http.waf" || c.ID == "http.no-host" {
			t.Errorf("deployment check %s ran", c.ID)
		}
	}
	app := false
	for _, f := range rep.Findings {
		if r, ok := catalog.Get(f.RuleID); ok && slices.Contains(r.Tags, "deployment") {
			t.Errorf("deployment finding %s", f.RuleID)
		}
		app = app || strings.HasPrefix(f.RuleID, "inject.xss") || strings.HasPrefix(f.RuleID, "http.files.")
	}
	if !app {
		t.Error("no application findings")
	}
	joined := strings.Join(notes, "\n")
	if !strings.Contains(joined, "--profile app:") || !strings.Contains(joined, "without a rate limit") {
		t.Errorf("notes: %s", joined)
	}
	// A check named exactly still runs.
	rep = run(t, scan.Request{Target: x.URL + "/", Checks: []string{"http.methods"}, Options: opts})
	if !slices.ContainsFunc(rep.Checks, func(c finding.CheckResult) bool { return c.ID == "http.methods" }) {
		t.Error("an explicitly named deployment check was left out")
	}
}
