package apps

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/internal/versions"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(ReactRSCTransport{}) }

const ruleReactRSCTransport = "app.react.cve-2026-126187"

// maxRSCTransportPages bounds the App Router pages whose RSC payload is
// fetched.
const maxRSCTransportPages = 6

// ReactRSCTransport checks React Server Components sites for CVE-2026-126187
// (GHSA-xqc2-xf4c-x3h3): writing a Flight response, React hands a byte
// stream the whole buffer of a typed array larger than 2 KB, which detaches
// it, so a second view on the same buffer is written empty while its row
// still declares its length. The reader (the framework's own server render,
// and the browser) then takes the bytes that follow, the next rows, for that
// view's data, and what the request put in those rows is read as Flight
// rows of its own: the advisory's remote code execution. Only responses
// that carry several typed arrays on one buffer and a value from the
// request are exposed.
//
// Two levels of evidence, neither of which injects anything:
//
//   - Observed (certain): an App Router page's RSC payload, fetched as the
//     client router does (RSC: 1), with a random marker in each of the
//     page's query parameters, has a binary row whose declared bytes begin
//     with the next row. Where the marker falls in those bytes, the
//     request's own input is what the reader misreads.
//   - Version (tentative): Next.js 15.0.0 to 15.5.27 or 16.0.0 to 16.4.0 on
//     the App Router (window.next={version,appDir:!0} in its client code),
//     or, for other RSC frameworks, React DOM 19.0.0 to 19.0.8, 19.1.0 to
//     19.1.9, 19.2.0 to 19.2.8, or 19.3.0. Next patched its copy of React in
//     place (16.4.0 and 16.4.1 both carry 19.3.0-canary-278794d7-20261002),
//     so on Next only its own version says.
//
// Measured against Next 16.4.0 (the misframed row, on the edge runtime) and
// 16.4.1 (fixed); Next's Node runtime writes these rows correctly in both.
type ReactRSCTransport struct{}

func (ReactRSCTransport) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.react-rsc-transport",
		Name: "React Server Components typed array transport (CVE-2026-126187)",
		Description: "On React Server Components sites, fetches App Router pages' RSC payloads as the client router does " +
			"and checks binary rows for the misframing behind CVE-2026-126187, and reports affected Next.js and React " +
			"versions from the client code (tentative). Nothing is injected.",
		Phase:         engine.PhaseActive,
		After:         []string{"js.libraries"},
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "node", "rce"},
		Rules:         []string{ruleReactRSCTransport},
	}
}

var (
	// nextClientVersion is Next.js's version in its client code, and
	// whether the app uses the App Router: window.next={version:"16.4.0",appDir:!0}.
	nextClientVersion = regexp.MustCompile(`window\.next\s*=\s*\{\s*version\s*:\s*"(\d+\.\d+\.\d+)"\s*,\s*appDir\s*:\s*(!0|true)`)
	// reactDOMVersion is React DOM's version in its client code.
	reactDOMVersion = regexp.MustCompile(`version\s*:\s*"(19\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)"\s*,\s*rendererPackageName\s*:\s*"react-dom"`)
	// flightBinaryRow is a Flight row holding a typed array: id, type, the
	// byte length in hex.
	flightBinaryRow = regexp.MustCompile(`([0-9a-f]{1,6}):([AOoUSsLlGgMmV])([0-9a-f]{1,8}),`)
	// flightRowStart is the start of a Flight row: an id and a value.
	flightRowStart = regexp.MustCompile(`^[0-9a-f]{1,6}:(?:[\[{"]|[A-Za-z]{1,2}[\[{"0-9a-f])`)
	// rscRuntime marks a page rendered by React Server Components.
	rscRuntime = regexp.MustCompile(`self\.__next_f|__FLIGHT_DATA|virtual:vite-rsc|__RSC_PAYLOAD`)
)

func (ReactRSCTransport) Run(ctx context.Context, env *engine.Env) error {
	if f := observeRSCTransport(ctx, env); f != nil {
		env.Emit(*f)
		return nil
	}
	if f := rscTransportVersion(env); f != nil {
		env.Emit(*f)
	}
	return nil
}

// rscTransportVersion reports an affected Next.js (App Router) or React DOM
// version in the client code, tentatively.
func rscTransportVersion(env *engine.Env) *finding.Finding {
	usesRSC := false
	for _, ex := range facts.SortedPages(env.KB) {
		if stack.NextAppRouter(ex) || rscRuntime.Match(ex.Body) ||
			strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "text/x-component") {
			usesRSC = true
			break
		}
	}
	for _, ex := range engine.Slice(env.KB, facts.Scripts) {
		if m := nextClientVersion.FindSubmatch(ex.Body); m != nil {
			v := string(m[1])
			if !nextAffected(v) {
				return nil // Next's own copy of React is what matters
			}
			return rscVersionFinding(ex, "Next.js "+v, "Next.js "+v+" on the App Router: 15.0.0 to 15.5.27 and 16.0.0 to 16.4.0 "+
				"are affected (fixed in 15.5.28 and 16.4.1)")
		}
	}
	if !usesRSC {
		return nil
	}
	for _, ex := range engine.Slice(env.KB, facts.Scripts) {
		if m := reactDOMVersion.FindSubmatch(ex.Body); m != nil {
			v := string(m[1])
			if !reactAffected(v) {
				return nil
			}
			return rscVersionFinding(ex, "React "+v, "React "+v+" with React Server Components: 19.0.0 to 19.0.8, 19.1.0 "+
				"to 19.1.9, 19.2.0 to 19.2.8, and 19.3.0 are affected (fixed in 19.0.9, 19.1.10, 19.2.9, 19.3.1)")
		}
	}
	return nil
}

func rscVersionFinding(ex *httpx.Exchange, product, why string) *finding.Finding {
	ev := ex.Evidence()
	ev.Highlight = strings.SplitN(product, " ", 2)[1]
	ev.Data = map[string]string{
		"version": product, "basis": "version, from the client code",
		"shown": why + ". Exposed only where a response carries several typed arrays on one buffer and a value from the " +
			"request; no such response was observed",
	}
	return &finding.Finding{RuleID: ruleReactRSCTransport, Confidence: finding.ConfidenceTentative,
		Location: finding.Location{URL: ex.Request.URL.String(), Method: http.MethodGet}, Key: "version", Evidence: ev}
}

// inRanges reports whether v is in one of the [lo, hi] ranges.
func inRanges(v string, ranges [][2]string) bool {
	pv, ok := versions.ParseVersion(v)
	if !ok {
		return false
	}
	for _, r := range ranges {
		lo, _ := versions.ParseVersion(r[0])
		hi, _ := versions.ParseVersion(r[1])
		if versions.Compare(pv, lo) >= 0 && versions.Compare(pv, hi) <= 0 {
			return true
		}
	}
	return false
}

func nextAffected(v string) bool {
	return inRanges(v, [][2]string{{"15.0.0", "15.5.27"}, {"16.0.0", "16.4.0"}})
}

// reactAffected reports an affected React release; canaries (whose version
// says nothing of fixes applied to them) aren't judged.
func reactAffected(v string) bool {
	if strings.Contains(v, "-") {
		return false
	}
	return inRanges(v, [][2]string{{"19.0.0", "19.0.8"}, {"19.1.0", "19.1.9"}, {"19.2.0", "19.2.8"}, {"19.3.0", "19.3.0"}})
}

// observeRSCTransport fetches App Router pages' RSC payloads, with a marker
// in their query parameters, and looks for a misframed binary row.
func observeRSCTransport(ctx context.Context, env *engine.Env) *finding.Finding {
	tried := 0
	seen := map[string]bool{}
	for _, ex := range facts.SortedPages(env.KB) {
		if tried >= maxRSCTransportPages || ctx.Err() != nil {
			break
		}
		// A page whose server render failed too: its render reads the
		// misframed rows (Next 16.4.0's edge runtime answered 500).
		if st := ex.Response.StatusCode; ex.Request.Method != http.MethodGet || (st != http.StatusOK && st < 500) || !stack.NextAppRouter(ex) {
			continue
		}
		u := *ex.Request.URL
		u.Fragment = ""
		if seen[u.Path] {
			continue
		}
		seen[u.Path] = true
		tried++
		marker := "yw" + strings.ToLower(inject.Letters(10))
		q := u.Query()
		for k := range q {
			q.Set(k, marker)
		}
		if len(q) == 0 {
			q.Set("yw", marker)
		}
		u.RawQuery = q.Encode()
		if f := rscMisframe(ctx, env, &u, marker); f != nil {
			return f
		}
	}
	return nil
}

// rscMisframe fetches u's RSC payload and reports a binary row whose
// declared bytes begin with the next row.
func rscMisframe(ctx context.Context, env *engine.Env, u *url.URL, marker string) *finding.Finding {
	ex := rscFetch(ctx, env, u)
	if ex == nil {
		return nil
	}
	body := string(ex.Body)
	for _, m := range flightBinaryRow.FindAllStringSubmatchIndex(body, 64) {
		n, err := strconv.ParseUint(body[m[6]:m[7]], 16, 32)
		if err != nil || n < 2048 {
			continue // written whole: only views larger than 2 KB are handed over
		}
		start := m[1]
		if !flightRowStart.MatchString(body[start:min(len(body), start+16)]) {
			continue
		}
		end := min(len(body), start+int(n))
		at := strings.Index(body[start:], marker)
		inside := at >= 0 && start+at < end
		ev := ex.Evidence()
		ev.Highlight = body[m[0]:m[1]]
		ev.Data = map[string]string{
			"row":      body[m[0]:m[1]],
			"declared": strconv.FormatUint(n, 10) + " bytes",
			"followed_by": strings.ToValidUTF8(body[start:min(len(body), start+48)], "") +
				" (the next row: the view was written empty)",
			"request_input_misread": strconv.FormatBool(inside),
			"shown": "a binary row declares bytes it doesn't carry, so the reader takes the rows after it for its data" +
				map[bool]string{true: ", among them the marker this request put in " + u.RawQuery +
					": the request's own input is read as Flight rows", false: ""}[inside],
		}
		return &finding.Finding{RuleID: ruleReactRSCTransport, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: ex.Request.URL.String(), Method: http.MethodGet}, Key: "observed", Evidence: ev}
	}
	return nil
}

// rscFetch fetches a page's RSC payload as Next's client router does (RSC:
// 1), following Next 16's redirect to its _rsc cache key.
func rscFetch(ctx context.Context, env *engine.Env, u *url.URL) *httpx.Exchange {
	cur := u.String()
	for range 3 {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cur, nil)
		if err != nil {
			return nil
		}
		req.Header.Set("RSC", "1")
		req.Header.Set("Accept", "*/*")
		ex, err := env.HTTP.Do(req)
		if err != nil {
			return nil
		}
		if s := ex.Response.StatusCode; s >= 300 && s < 400 {
			next, err := ex.Request.URL.Parse(ex.Response.Header.Get("Location"))
			if err != nil || !strings.EqualFold(next.Host, u.Host) {
				return nil
			}
			cur = next.String()
			continue
		}
		if ex.Response.StatusCode != http.StatusOK ||
			!strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "text/x-component") {
			return nil
		}
		return ex
	}
	return nil
}
