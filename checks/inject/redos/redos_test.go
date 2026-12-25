package redos

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// fake is a server whose response time is a function of the input's
// length, for the input and for its control; sent records what was sent.
type fake struct {
	input, control func(n int) time.Duration
	status         func(n int) int
	sent           []string
}

func (f *fake) send(ctx context.Context, n int, control bool) (*httpx.Exchange, error) {
	d := f.input(n)
	kind := "input"
	if control {
		kind = "control"
		d = time.Millisecond
		if f.control != nil {
			d = f.control(n)
		}
	}
	f.sent = append(f.sent, fmt.Sprintf("%s %d", kind, n))
	if d >= ceiling {
		return nil, context.DeadlineExceeded
	}
	st := http.StatusOK
	if f.status != nil {
		st = f.status(n)
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://example.com/", nil)
	return &httpx.Exchange{Request: req, Response: &http.Response{StatusCode: st, Header: http.Header{}}, Duration: d}, nil
}

func ms(f float64) time.Duration { return time.Duration(f * float64(time.Millisecond)) }

// backtracking doubles per character past n0 (by factor g).
func backtracking(n0 int, g float64) func(int) time.Duration {
	return func(n int) time.Duration { return ms(1 + math.Pow(g, float64(n-n0))) }
}

var quiet = slog.New(slog.DiscardHandler)

func TestExponential(t *testing.T) {
	b := baseline{base: time.Millisecond, floor: minFloor}
	tests := []struct {
		name    string
		f       fake
		want    bool
		maxSent time.Duration // the slowest response the probes may cause
	}{
		{"doubles per character", fake{input: backtracking(20, 2)}, true, 2 * time.Second},
		{"Fibonacci growth", fake{input: backtracking(24, 1.6)}, true, 2 * time.Second},
		{"quadruples per character", fake{input: backtracking(22, 4)}, true, ceiling},
		{"flat", fake{input: func(int) time.Duration { return 2 * time.Millisecond }}, false, 0},
		{"slower with length, linearly", fake{input: func(n int) time.Duration { return ms(15 * float64(n)) }}, false, 0},
		{"the control is as slow", fake{input: backtracking(20, 2), control: backtracking(20, 2)}, false, 0},
		{"one slow response", fake{input: func(n int) time.Duration {
			if n == 28 {
				return time.Second
			}
			return 2 * time.Millisecond
		}}, false, 0},
		{"capped by a backtracking limit", fake{input: func(n int) time.Duration {
			return min(backtracking(18, 2)(n), 20*time.Millisecond)
		}}, false, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := exponential(context.Background(), quiet, tt.f.send, families[0], b)
			if err != nil {
				t.Fatal(err)
			}
			if (r != nil) != tt.want {
				t.Fatalf("found %v, want %v; sent %v", r != nil, tt.want, tt.f.sent)
			}
			if r == nil {
				return
			}
			if len(r.samples) < 3 || r.growth != "exponential" {
				t.Errorf("result %+v", r)
			}
			for _, s := range tt.f.sent {
				var kind string
				var n int
				_, _ = fmt.Sscanf(s, "%s %d", &kind, &n)
				if kind == "input" && tt.f.input(n) > tt.maxSent {
					t.Errorf("sent length %d, which takes %v", n, tt.f.input(n))
				}
			}
		})
	}
}

func TestPolynomial(t *testing.T) {
	b := baseline{base: time.Millisecond, floor: minFloor}
	quadratic := func(n int) time.Duration { return ms(1 + math.Pow(float64(n)/1000, 2)) }
	tests := []struct {
		name string
		f    fake
		want bool
	}{
		{"quadratic", fake{input: quadratic}, true},
		{"quartic, past the target in one doubling", fake{input: func(n int) time.Duration {
			return ms(1 + 30*math.Pow(float64(n)/8000, 4))
		}}, true},
		{"linear", fake{input: func(n int) time.Duration { return ms(float64(n) / 50) }}, false},
		{"refused past 8,000", fake{input: quadratic, status: func(n int) int {
			if n > 8000 {
				return http.StatusRequestHeaderFieldsTooLarge
			}
			return http.StatusOK
		}}, false},
		{"the control is as slow", fake{input: quadratic, control: quadratic}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := polynomial(context.Background(), quiet, tt.f.send, b)
			if err != nil {
				t.Fatal(err)
			}
			if (r != nil) != tt.want {
				t.Fatalf("found %v, want %v; sent %v", r != nil, tt.want, tt.f.sent)
			}
		})
	}
}

// slowRun is how long a backtracking pattern like ^(\w+\s?)*$ would take
// over s, simulated: a run of word characters before a character the
// pattern can't match takes 2^(run-20) ms.
var trailingRun = regexp.MustCompile(`(\w+)[^\w\s]$`)

func slowRun(s string) time.Duration {
	m := trailingRun.FindStringSubmatch(s)
	if m == nil || len(m[1]) < 16 {
		return 0
	}
	return min(ms(math.Pow(2, float64(len(m[1])-20))), 3*time.Second)
}

func TestCheck(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", `"v1"`)
		_, _ = fmt.Fprint(w, `<html><body>
			<form action="/search"><input name="q" value="alice"></form>
			<form action="/safe"><input name="q" value="alice"></form>
			<form action="/login" method="post"><input name="user" value="alice"></form>
		</body></html>`)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(slowRun(r.URL.Query().Get("q")))
		_, _ = fmt.Fprint(w, "results")
	})
	mux.HandleFunc("/safe", func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, "results") })
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		// python-multipart's option pattern, simulated: an unclosed quoted
		// value of backslashes.
		if i := strings.Index(r.Header.Get("Content-Type"), `="`); i >= 0 {
			n := strings.Count(r.Header.Get("Content-Type")[i:], `\`)
			if n >= 20 {
				time.Sleep(min(ms(math.Pow(1.6, float64(n-24))), 3*time.Second))
			}
		}
		_, _ = fmt.Fprint(w, "invalid")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 10, MaxDepth: 2}, Check{})
	var got []string
	for _, f := range rep.Findings {
		if f.RuleID == rule {
			got = append(got, f.Location.Method+" "+strings.TrimPrefix(f.Location.URL, srv.URL)+" "+f.Location.Parameter+" "+f.Confidence.String())
			if f.Evidence.Data["timings"] == "" || f.Evidence.Data["control"] == "" {
				t.Errorf("evidence %v", f.Evidence.Data)
			}
		}
	}
	slices.Sort(got)
	want := []string{"GET /search?q=alice q certain", "POST /login Content-Type certain"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %q\nwant %q", got, want)
	}

	// A safe scan doesn't send them.
	rep = enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 10, MaxDepth: 2}, Check{})
	for _, f := range rep.Findings {
		if f.RuleID == rule {
			t.Errorf("safe scan: %s", f.Location.URL)
		}
	}
}

func TestIfNoneMatch(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"v1"`)
		// split(/\s*,\s*/) over a run of spaces, simulated: quadratic.
		inm := r.Header.Get("If-None-Match")
		if run := len(inm) - len(strings.TrimLeft(strings.TrimPrefix(inm, "x"), " ")) - 1; run > 1000 && strings.HasSuffix(inm, ",") {
			time.Sleep(ms(math.Pow(float64(run)/1000, 2)))
		}
		_, _ = fmt.Fprint(w, "<html><body>home</body></html>")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, Check{})
	var found *finding.Finding
	for i, f := range rep.Findings {
		if f.RuleID == rule {
			found = &rep.Findings[i]
		}
	}
	if found == nil || found.Location.Parameter != "If-None-Match" || found.Confidence != finding.ConfidenceFirm {
		t.Fatalf("finding %+v", found)
	}
	if v := found.Evidence.Request.Headers["If-None-Match"]; len(v) != 1 || len(v[0]) > 100 {
		t.Errorf("the header in the evidence: %d bytes", len(v[0]))
	}
}

func TestBaselineOutlier(t *testing.T) {
	// One control stalls (a pause on a busy server): the floor stays low.
	i := 0
	send := func(ctx context.Context, n int, control bool) (*httpx.Exchange, error) {
		d := 2 * time.Millisecond
		if i == 3 {
			d = 800 * time.Millisecond
		}
		i++
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://example.com/", nil)
		return &httpx.Exchange{Request: req, Response: &http.Response{StatusCode: 200, Header: http.Header{}}, Duration: d}, nil
	}
	b, err := measureBaseline(context.Background(), send, 10)
	if err != nil || b.floor != minFloor || b.base != 2*time.Millisecond {
		t.Errorf("baseline %+v, %v", b, err)
	}
}

func TestNoisyServer(t *testing.T) {
	// Controls vary by 100ms: the floor is 300ms, and growth must clear it.
	b := baseline{base: time.Millisecond, floor: 300 * time.Millisecond}
	quadratic := fake{input: func(n int) time.Duration { return ms(1 + math.Pow(float64(n)/1000, 2)) }}
	if r, err := polynomial(context.Background(), quiet, quadratic.send, b); err != nil || r == nil {
		t.Errorf("quadratic on a noisy server not found; sent %v", quadratic.sent)
	}
	doubling := fake{input: backtracking(20, 2)}
	if r, err := exponential(context.Background(), quiet, doubling.send, families[0], b); err != nil || r == nil {
		t.Errorf("exponential on a noisy server not found; sent %v", doubling.sent)
	}
}

// spaceRun is the length of the run of spaces after the first character of
// v (the list header probe's "x", spaces, "x,").
// TestConfirmTakesTurns: response times that rose by chance on a busy server
// (those of a Mealie scan) aren't confirmed: the input isn't slow each time.
func TestConfirmTakesTurns(t *testing.T) {
	t.Parallel()
	ss := []sample{{n: 28, d: ms(883)}, {n: 29, d: ms(1067)}, {n: 32, d: ms(1803)}}
	b := baseline{base: ms(227), floor: ms(520)}
	for name, c := range map[string]struct {
		inputs, controls []float64
		want             bool
	}{
		"busy":              {[]float64{1315, 240, 900}, []float64{732, 180, 410}, false},
		"all slow":          {[]float64{1315, 1200, 1400}, []float64{732, 900, 650}, false},
		"a slow pattern":    {[]float64{1800, 1790, 1850}, []float64{230, 225, 240}, true},
		"and one stall too": {[]float64{1800, 1790, 1850}, []float64{230, 2000, 240}, true},
	} {
		in, ctl := 0, 0
		send := func(ctx context.Context, n int, control bool) (*httpx.Exchange, error) {
			f := &fake{}
			if control {
				d := ms(c.controls[ctl])
				ctl++
				f.control = func(int) time.Duration { return d }
				f.input = f.control
			} else {
				d := ms(c.inputs[in])
				in++
				f.input = func(int) time.Duration { return d }
			}
			return f.send(ctx, n, control)
		}
		r, err := confirm(context.Background(), send, ss, b, nil, "exponential", 1.2)
		if err != nil || (r != nil) != c.want {
			t.Errorf("%s: %+v, %v", name, r, err)
		}
	}
}

func spaceRun(v string) int {
	return len(v) - len(strings.TrimLeft(strings.TrimPrefix(v, "x"), " ")) - 1
}

// TestAcceptEncoding: Rack's quality-value parsing (Rack::Deflater) before
// 2.2.6.4, split(/\s*,\s*/) over Accept-Encoding, simulated: quadratic over
// the run of spaces (CVE-2023-27539).
func TestAcceptEncoding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ae := r.Header.Get("Accept-Encoding"); spaceRun(ae) > 1000 && strings.HasSuffix(ae, ",") {
			time.Sleep(ms(math.Pow(float64(spaceRun(ae))/1000, 2)))
		}
		_, _ = fmt.Fprint(w, "<html><body>home</body></html>")
	}))
	t.Cleanup(srv.Close)
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, Check{})
	fs := enginetest.Find(rep, rule)
	if len(fs) != 1 || fs[0].Location.Parameter != "Accept-Encoding" || !strings.Contains(fs[0].Evidence.Data["cve"], "CVE-2023-27539") {
		t.Fatalf("findings %+v", fs)
	}
}

// TestContentTypeSpaces: a form whose Content-Type a media type parser
// splits with /\s*[;,]\s*/ (Rack before 3.0.9.1, CVE-2024-25126), simulated:
// quadratic over a run of spaces followed by a character and a semicolon.
// A control of letters stays fast.
func TestContentTypeSpaces(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			ct := r.Header.Get("Content-Type")
			if i := strings.Index(ct, "  "); i >= 0 && strings.HasSuffix(ct, "x;") {
				run := len(ct) - i - 2
				time.Sleep(ms(math.Pow(float64(run)/1000, 2)))
			}
			_, _ = fmt.Fprint(w, "<html><body>thanks</body></html>")
			return
		}
		_, _ = fmt.Fprint(w, `<html><body><form method="post" action="/"><input name="name"><button>Send</button></form></body></html>`)
	}))
	t.Cleanup(srv.Close)
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 3}, Check{})
	var found *finding.Finding
	for i, f := range rep.Findings {
		if f.RuleID == rule && f.Location.Parameter == "Content-Type" {
			found = &rep.Findings[i]
		}
	}
	if found == nil || !strings.Contains(found.Evidence.Data["cve"], "CVE-2024-25126") {
		t.Fatalf("findings %+v", rep.Findings)
	}
}

// TestAccept: Rails 7.1's quality parameter search, /\s*;\s*q="?/ over
// Accept, simulated: quadratic over a run of spaces before "x;", answered
// 406 as Rails answers an Accept it can't serve (CVE-2024-26142). The 406
// isn't taken for a refusal.
func TestAccept(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := r.Header.Get("Accept")
		if i := strings.Index(a, "  "); i >= 0 && strings.HasSuffix(a, "x;") {
			time.Sleep(ms(math.Pow(float64(len(a)-i-2)/1000, 2)))
			w.WriteHeader(http.StatusNotAcceptable)
			return
		}
		_, _ = fmt.Fprint(w, "<html><body>home</body></html>")
	}))
	t.Cleanup(srv.Close)
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, Check{})
	var found []finding.Finding
	for _, f := range enginetest.Find(rep, rule) {
		if f.Location.Parameter == "Accept" {
			found = append(found, f)
		}
	}
	if len(found) != 1 || !strings.Contains(found[0].Evidence.Data["cve"], "CVE-2024-26142") {
		t.Fatalf("findings %+v", rep.Findings)
	}
}

// TestRange: Rack's byte range match, /(\d*)-(\d*)/ over each range,
// simulated on the stylesheet the page links to: quadratic over a run of
// digits before "x-" (CVE-2022-44570).
func TestRange(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/assets/site.css" {
			rg := strings.TrimPrefix(r.Header.Get("Range"), "bytes=")
			if run := len(rg) - len(strings.TrimLeft(rg, "0123456789")); run > 1000 && strings.HasSuffix(rg, "x-") {
				time.Sleep(ms(math.Pow(float64(run)/1000, 2)))
			}
			w.Header().Set("Content-Type", "text/css")
			_, _ = fmt.Fprint(w, "body{color:#333}")
			return
		}
		_, _ = fmt.Fprint(w, `<html><head><link rel="stylesheet" href="/assets/site.css"></head><body>home</body></html>`)
	}))
	t.Cleanup(srv.Close)
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, Check{})
	var found []finding.Finding
	for _, f := range enginetest.Find(rep, rule) {
		if f.Location.Parameter == "Range" {
			found = append(found, f)
		}
	}
	if len(found) != 1 || !strings.HasSuffix(found[0].Location.URL, "/assets/site.css") {
		t.Fatalf("findings %+v", rep.Findings)
	}
}

// TestForwardedHost: Rails' cookie domain match (domain: :all) over the
// host X-Forwarded-Host sets, simulated: quadratic over a run of letters
// before "..", on a page that sets a cookie (CVE-2023-22792). It's tried
// only at the dangerous level.
func TestForwardedHost(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := r.Header.Get("X-Forwarded-Host"); strings.HasSuffix(h, "..") {
			time.Sleep(ms(math.Pow(float64(len(h))/1000, 2)))
		}
		http.SetCookie(w, &http.Cookie{Name: "_session", Value: "s", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		_, _ = fmt.Fprint(w, "<html><body>home</body></html>")
	}))
	t.Cleanup(srv.Close)
	for _, level := range []engine.Intrusiveness{engine.Intrusive, engine.Dangerous} {
		rep := enginetest.Run(t, srv.URL+"/", level, recon.Root{}, Check{})
		var found []finding.Finding
		for _, f := range enginetest.Find(rep, rule) {
			if f.Location.Parameter == "X-Forwarded-Host" {
				found = append(found, f)
			}
		}
		if want := level == engine.Dangerous; (len(found) == 1) != want ||
			(want && !strings.Contains(found[0].Evidence.Data["cve"], "CVE-2023-22792")) {
			t.Errorf("at %v: %+v", level, found)
		}
	}
}

// TestCookie: Python's http.cookies unquoting, simulated: quadratic over
// the escaped backslashes in a quoted Cookie value (CVE-2024-7592,
// Tornado's CVE-2024-52804).
func TestCookie(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c := r.Header.Get("Cookie"); strings.Contains(c, `\\\\`) {
			time.Sleep(ms(math.Pow(float64(strings.Count(c, `\\`))/1000, 2)))
		}
		_, _ = fmt.Fprint(w, "<html><body>home</body></html>")
	}))
	t.Cleanup(srv.Close)
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, Check{})
	var found []finding.Finding
	for _, f := range enginetest.Find(rep, rule) {
		if f.Location.Parameter == "Cookie" {
			found = append(found, f)
		}
	}
	if len(found) != 1 || !strings.Contains(found[0].Evidence.Data["cve"], "CVE-2024-7592") {
		t.Fatalf("findings %+v", rep.Findings)
	}
}

// TestForwarded: Rack 3.0's Forwarded parsing, simulated: quadratic over a
// run of spaces before "x;" (CVE-2024-26146).
func TestForwarded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f := r.Header.Get("Forwarded"); strings.HasSuffix(f, "x;") && strings.Contains(f, "  ") {
			time.Sleep(ms(math.Pow(float64(strings.Count(f, " "))/1000, 2)))
		}
		_, _ = fmt.Fprint(w, "<html><body>home</body></html>")
	}))
	t.Cleanup(srv.Close)
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, Check{})
	var found []finding.Finding
	for _, f := range enginetest.Find(rep, rule) {
		if f.Location.Parameter == "Forwarded" {
			found = append(found, f)
		}
	}
	if len(found) != 1 || !strings.Contains(found[0].Evidence.Data["cve"], "CVE-2024-26146") {
		t.Fatalf("findings %+v", rep.Findings)
	}
}

// TestTokenAuth: Rails's token authentication, simulated: every request
// refused (401, WWW-Authenticate: Token), quadratic over a run of spaces
// before "x," in the Authorization header (CVE-2024-47887). The 401 is the
// page's own answer, not a refusal of the length.
func TestTokenAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/items" {
			_, _ = fmt.Fprint(w, `<html><body><a href="/api/items">Items</a></body></html>`)
			return
		}
		if a := r.Header.Get("Authorization"); strings.HasSuffix(a, "x,") && strings.Contains(a, "  ") {
			time.Sleep(ms(math.Pow(float64(strings.Count(a, " "))/1000, 2)))
		}
		w.Header().Set("WWW-Authenticate", `Token realm="Application"`)
		http.Error(w, "HTTP Token: Access denied.", http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 5}, Check{})
	var found []finding.Finding
	for _, f := range enginetest.Find(rep, rule) {
		if f.Location.Parameter == "Authorization" {
			found = append(found, f)
		}
	}
	if len(found) != 1 || !strings.Contains(found[0].Evidence.Data["cve"], "CVE-2024-47887") {
		t.Fatalf("findings %+v", rep.Findings)
	}
}

// TestQueryString: Rails's logged parameter filtering, simulated:
// quadratic over a query string's run of letters without an "=" before
// "&=x", and the query refused past 10,000 characters as Puma refuses it
// (CVE-2024-41128): the growth below the cap is enough.
func TestQueryString(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.RawQuery
		if len(q) > 10000 {
			http.Error(w, "URI Too Long", http.StatusRequestURITooLong)
			return
		}
		if strings.HasSuffix(q, "&=x") && !strings.Contains(strings.TrimSuffix(q, "&=x"), "=") {
			time.Sleep(ms(3 * math.Pow(float64(len(q))/1000, 2)))
		}
		_, _ = fmt.Fprint(w, "<html><body>home</body></html>")
	}))
	t.Cleanup(srv.Close)
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, Check{})
	var found []finding.Finding
	for _, f := range enginetest.Find(rep, rule) {
		if f.Location.Parameter == "(query string)" {
			found = append(found, f)
		}
	}
	if len(found) != 1 || !strings.Contains(found[0].Evidence.Data["cve"], "CVE-2024-41128") {
		t.Fatalf("findings %+v", rep.Findings)
	}
}
