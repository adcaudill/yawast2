package apps

import (
	"bytes"
	"context"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(React2Shell{}) }

const ruleReact2Shell = "app.react.cve-2025-55182"

// maxReact2ShellPages bounds the App Router pages probed.
const maxReact2ShellPages = 3

// React2Shell checks Next.js App Router sites for CVE-2025-55182
// ("React2Shell"; also CVE-2025-66478 for Next.js): React Server Components
// decode a Server Action's Flight payload by walking reference paths such
// as "$1:a:b" with value = value[key] and no own-property check, so a
// reference can reach any object's constructor, and from there Function,
// which the public exploit calls. Next.js decodes the payload before it
// looks up the action, so no valid action ID is needed.
//
// The check proves the flaw without running anything. Each probe is a
// multipart Server Action request with a random action ID, whose root chunk
// references chunk 1, an empty object:
//
//  1. trigger, ["$1:<x>:<y>"]: {}.x is undefined, and reading y from it
//     throws, so a vulnerable server answers 500 with a Flight error chunk
//     (text/x-component, E{"digest":...});
//  2. control, ["$1:<x>"]: undefined, no error: the server answers as for
//     any unknown action (404, "Server action not found.");
//  3. constructor, ["$1:constructor:constructor:name:length"]: through the
//     prototype to Function, then to its name's length (8), without calling
//     it: no error, the same answer as the control. This is the step the
//     exploit relies on;
//  4. the trigger again, with new names: the same error.
//
// Fixed versions skip non-own properties (no error at all) or reject every
// such reference (every probe fails alike), and later Next.js versions
// reject unknown actions before decoding; none matches all four. Measured
// against Next.js 15.5.6 and 16.0.6 (vulnerable), and 15.5.7, 16.0.7, and
// 16.5.0 (fixed). Sites on Vercel or Netlify, whose runtimes block the
// exploit, are noted rather than reported.
type React2Shell struct{}

func (React2Shell) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.react2shell",
		Name: "React Server Components RCE (React2Shell, CVE-2025-55182)",
		Description: "On Next.js App Router pages, sends Server Action requests whose Flight references show " +
			"whether the server resolves properties through the prototype (to Function, never called): the flaw " +
			"behind CVE-2025-55182.",
		Phase:         engine.PhaseActive,
		Requires:      []engine.Requirement{stack.Needs(stack.Framework, "next.js")},
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "node", "rce"},
		Rules:         []string{ruleReact2Shell},
	}
}

func (React2Shell) Run(ctx context.Context, env *engine.Env) error {
	for _, page := range react2ShellPages(env) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if done := probeReact2Shell(ctx, env, page); done {
			return nil
		}
	}
	return nil
}

// react2ShellPages returns App Router pages to probe: the target first,
// then crawled pages, GET responses that show the App Router. Without any,
// the target is probed when the site says it is Next.js (X-Powered-By).
func react2ShellPages(env *engine.Env) []string {
	var out []string
	seen := map[string]bool{}
	for _, ex := range facts.SortedPages(env.KB) {
		if ex.Request.Method != http.MethodGet || ex.Response.StatusCode != http.StatusOK || !stack.NextAppRouter(ex) {
			continue
		}
		u := *ex.Request.URL
		u.RawQuery, u.Fragment = "", ""
		if k := u.String(); !seen[k] && len(out) < maxReact2ShellPages {
			seen[k] = true
			out = append(out, k)
		}
	}
	if len(out) == 0 && stack.Of(env).Has(stack.Framework, "next.js", stack.Certain) {
		out = append(out, env.Target.String())
	}
	return out
}

// flightError matches the error chunk React writes for an exception while
// decoding: a line "<id>:E{"digest":...}".
var flightError = regexp.MustCompile(`(?m)^[0-9a-f]+:E\{"digest"`)

func isFlightError(ex *httpx.Exchange) bool {
	return ex.Response.StatusCode == http.StatusInternalServerError &&
		strings.HasPrefix(strings.ToLower(ex.Response.Header.Get("Content-Type")), "text/x-component") &&
		flightError.Match(ex.Body)
}

// sendFlight sends a Server Action request with a random action ID whose
// root chunk (part 0) is root and whose chunk 1 is an empty object. Part 1
// comes first: the decoder resolves chunks in order.
func sendFlight(ctx context.Context, env *engine.Env, page, root string) (*httpx.Exchange, error) {
	boundary := "----yawast" + inject.Token(16)
	var b bytes.Buffer
	b.WriteString("--" + boundary + "\r\nContent-Disposition: form-data; name=\"1\"\r\n\r\n{}\r\n")
	b.WriteString("--" + boundary + "\r\nContent-Disposition: form-data; name=\"0\"\r\n\r\n" + root + "\r\n")
	b.WriteString("--" + boundary + "--\r\n")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, page, &b)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
	req.Header.Set("Next-Action", inject.Token(40))
	return env.HTTP.Do(req)
}

// constructorPath resolves, on a vulnerable server, to Function's name's
// length: the exploit's step, without calling anything.
const constructorPath = `["$1:constructor:constructor:name:length"]`

func missingPath(n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = inject.Token(8)
	}
	return `["$1:` + strings.Join(parts, ":") + `"]`
}

// probeReact2Shell runs the four probes on page; it reports whether the
// check is done (a finding, or a note that ends it).
func probeReact2Shell(ctx context.Context, env *engine.Env, page string) bool {
	trigger := missingPath(2)
	a, err := sendFlight(ctx, env, page, trigger)
	if err != nil || !isFlightError(a) {
		return false
	}
	c, err1 := sendFlight(ctx, env, page, missingPath(1))
	p, err2 := sendFlight(ctx, env, page, constructorPath)
	again, err3 := sendFlight(ctx, env, page, missingPath(2))
	if err1 != nil || err2 != nil || err3 != nil {
		return false
	}
	if isFlightError(c) || c.Response.StatusCode == http.StatusInternalServerError {
		env.Note("Server Action requests to " + page + " fail with any Flight reference, so whether property paths " +
			"reach the prototype could not be told; not reported")
		return false
	}
	if isFlightError(p) || p.Response.StatusCode != c.Response.StatusCode || !isFlightError(again) {
		return false
	}
	if host := mitigatingHost(a); host != "" {
		env.Note("the React2Shell probes matched at " + page + ", but the site is served by " + host +
			", whose runtime blocks the exploit; not reported")
		return true
	}
	ev := a.Evidence()
	ev.Label = "Trigger: a path through a missing property"
	ev.Payload = trigger
	ev.Highlight = string(flightError.Find(a.Body))
	ev.Data = map[string]string{
		"how": "a path through a missing property fails while decoding (500, a Flight error chunk); one missing " +
			"property doesn't; and a path through constructor.constructor (Function, not called) resolves like " +
			"the control: references are resolved through the prototype, the step the exploit needs",
		"control_status":     strconv.Itoa(c.Response.StatusCode),
		"constructor_status": strconv.Itoa(p.Response.StatusCode),
	}
	ev.Related = []finding.Exchange{
		c.Exchange("Control: one missing property"),
		p.Exchange("Constructor path: " + constructorPath + " (resolves to Function's name length; nothing is called)"),
		again.Exchange("Trigger, repeated with new property names"),
	}
	env.Emit(finding.Finding{RuleID: ruleReact2Shell, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: page, Method: http.MethodPost}, Evidence: ev})
	return true
}

// mitigatingHost names a hosting platform that blocks the exploit at
// runtime (Vercel, Netlify), or returns "".
func mitigatingHost(ex *httpx.Exchange) string {
	h := ex.Response.Header
	switch server := strings.ToLower(h.Get("Server")); {
	case server == "vercel":
		return "Vercel"
	case server == "netlify" || h.Get("Netlify-Vary") != "":
		return "Netlify"
	}
	return ""
}
