package apps

import (
	"bytes"
	"context"
	"mime/multipart"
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

func init() { engine.Register(ReactSource{}) }

const ruleReactSource = "app.react.cve-2025-55183"

// maxSourceActions bounds the Server Functions called.
const maxSourceActions = 4

// ReactSource checks React Server Components sites for CVE-2025-55183
// (GHSA-925w-6v3x-g4j4; Next.js GHSA-w37m-7fhw-fmv9): a Server Function
// passed a reference to a Server Function ($F) receives the function
// itself, and one that stringifies its argument (`Hello, ${name}!`)
// returns that function's compiled source, with whatever the bundler
// inlined into it.
//
// Two levels of evidence:
//
//   - Version (tentative, passive): Next.js 15.0.0 to 15.0.5, 15.1.0 to
//     15.1.9, 15.2.0 to 15.2.6, 15.3.0 to 15.3.6, 15.4.0 to 15.4.8, 15.5.0 to
//     15.5.7, or 16.0.0 to 16.0.8 on the App Router, from its client code;
//     for other frameworks, React DOM 19.0.0 to 19.0.1, 19.1.0 to 19.1.2, or
//     19.2.0 to 19.2.1.
//   - Observed (certain), at --level dangerous only: calling a Server
//     Function runs it, with whatever it does. The check calls the ones its
//     client code names (createServerReference("<id>", ...)) with a random
//     marker, and one that answers with the marker gets a reference to
//     itself: a vulnerable server answers with its source (async function
//     c(a){...}), a fixed one with a placeholder or an error. The evidence
//     keeps the source's length and first characters, not the source.
//
// Measured against Next 16.0.8 (vulnerable) and 16.0.9 (fixed).
type ReactSource struct{}

func (ReactSource) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.react-source",
		Name: "React Server Functions source exposure (CVE-2025-55183)",
		Description: "Reports affected Next.js and React versions from the client code (tentative), and, at the dangerous " +
			"level, passes a Server Function that echoes its argument a reference to itself: whether its source comes back.",
		Phase:         engine.PhaseActive,
		After:         []string{"js.libraries"},
		Intrusiveness: engine.Safe,
		Escalates:     []engine.Escalation{{Level: engine.Dangerous, Adds: "Calls the Server Functions the client code names with a marker, and passes one that echoes it a reference to itself, to see whether it returns its source (kept only by length)."}},
		Tags:          []string{"apps", "node", "disclosure"},
		Rules:         []string{ruleReactSource},
	}
}

// serverReference is a Server Function's id in client code.
var serverReference = regexp.MustCompile(`createServerReference\)?\(\s*"([0-9a-f]{40,42})"`)

func (ReactSource) Run(ctx context.Context, env *engine.Env) error {
	if env.Allows(engine.Dangerous) {
		if f := observeReactSource(ctx, env); f != nil {
			env.Emit(*f)
			return nil
		}
	}
	if f := reactSourceVersion(env); f != nil {
		env.Emit(*f)
	}
	return nil
}

func reactSourceVersion(env *engine.Env) *finding.Finding {
	for _, ex := range engine.Slice(env.KB, facts.Scripts) {
		if m := nextClientVersion.FindSubmatch(ex.Body); m != nil {
			v := string(m[1])
			if !inRanges(v, [][2]string{{"15.0.0", "15.0.5"}, {"15.1.0", "15.1.9"}, {"15.2.0", "15.2.6"}, {"15.3.0", "15.3.6"},
				{"15.4.0", "15.4.8"}, {"15.5.0", "15.5.7"}, {"16.0.0", "16.0.8"}}) {
				return nil
			}
			return reactSourceVersionFinding(ex, "Next.js "+v, "Next.js "+v+" on the App Router (fixed in 15.0.6, 15.1.10, "+
				"15.2.7, 15.3.7, 15.4.9, 15.5.8, 16.0.9)")
		}
	}
	usesRSC := false
	for _, ex := range facts.SortedPages(env.KB) {
		if stack.NextAppRouter(ex) || rscRuntime.Match(ex.Body) {
			usesRSC = true
			break
		}
	}
	if !usesRSC {
		return nil
	}
	for _, ex := range engine.Slice(env.KB, facts.Scripts) {
		if m := reactDOMVersion.FindSubmatch(ex.Body); m != nil {
			v := string(m[1])
			if strings.Contains(v, "-") || !inRanges(v, [][2]string{{"19.0.0", "19.0.1"}, {"19.1.0", "19.1.2"}, {"19.2.0", "19.2.1"}}) {
				return nil
			}
			return reactSourceVersionFinding(ex, "React "+v, "React "+v+" with React Server Components (fixed in 19.0.2, "+
				"19.1.3, 19.2.2)")
		}
	}
	return nil
}

func reactSourceVersionFinding(ex *httpx.Exchange, product, why string) *finding.Finding {
	ev := ex.Evidence()
	ev.Highlight = strings.SplitN(product, " ", 2)[1]
	ev.Data = map[string]string{
		"version": product, "basis": "version, from the client code",
		"shown": why + ". Exposed where a Server Function stringifies its argument; --level dangerous calls them to see",
	}
	return &finding.Finding{RuleID: ruleReactSource, Confidence: finding.ConfidenceTentative,
		Location: finding.Location{URL: ex.Request.URL.String(), Method: http.MethodGet}, Key: "version", Evidence: ev}
}

// callAction calls Server Function id at page, with a body and its
// content type.
func callAction(ctx context.Context, env *engine.Env, page, id string, body []byte, contentType string) *httpx.Exchange {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, page, bytes.NewReader(body))
	if err != nil {
		return nil
	}
	req.Header.Set("Next-Action", id)
	req.Header.Set("Accept", "text/x-component")
	req.Header.Set("Content-Type", contentType)
	ex, err := env.HTTP.Do(req)
	if err != nil || ex.Response.StatusCode != http.StatusOK {
		return nil
	}
	return ex
}

// functionSource matches a function's source where a value was echoed.
var functionSource = regexp.MustCompile(`^(?:async\s+)?function\b[^(]{0,40}\(`)

func observeReactSource(ctx context.Context, env *engine.Env) *finding.Finding {
	type action struct{ id, page string }
	var actions []action
	seen := map[string]bool{}
	for _, ex := range engine.Slice(env.KB, facts.Scripts) {
		for _, m := range serverReference.FindAllSubmatch(ex.Body, 8) {
			if id := string(m[1]); !seen[id] && len(actions) < maxSourceActions {
				seen[id] = true
				actions = append(actions, action{id, env.Target.String()})
			}
		}
	}
	for _, a := range actions {
		if ctx.Err() != nil {
			return nil
		}
		marker := "yw" + strings.ToLower(inject.Letters(10))
		plain := callAction(ctx, env, a.page, a.id, []byte(`["`+marker+`"]`), "text/plain;charset=UTF-8")
		if plain == nil {
			continue
		}
		before, _, echoes := strings.Cut(string(plain.Body), marker)
		if !echoes {
			continue // only one that answers with its argument can show it
		}
		// The same function, as its own argument: a Server Function
		// reference, outlined as part 1.
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("0", `["$F1"]`)
		_ = mw.WriteField("1", `{"id":"`+a.id+`","bound":null}`)
		_ = mw.Close()
		ref := callAction(ctx, env, a.page, a.id, buf.Bytes(), mw.FormDataContentType())
		if ref == nil {
			continue
		}
		// Where the marker was echoed: the text after the same prefix (the
		// line holding it, as the row ids and keys repeat).
		lineStart := strings.LastIndexByte(before, '\n') + 1
		prefix := before[lineStart:]
		body := string(ref.Body)
		i := strings.Index(body, prefix)
		if prefix == "" || i < 0 {
			continue
		}
		echoed := body[i+len(prefix):]
		if !functionSource.MatchString(echoed) || strings.Contains(echoed[:min(len(echoed), 80)], "[omitted code]") {
			continue
		}
		end := strings.IndexByte(echoed, '\n')
		if end < 0 {
			end = len(echoed)
		}
		shown := echoed[:min(end, 24)]
		ev := ref.Evidence()
		// The source isn't kept: what the bundler inlined into it may be
		// a secret.
		if ev.Response != nil {
			ev.Response.Body = strings.Replace(ev.Response.Body, echoed[:end], shown+"... [function source, "+strconv.Itoa(end)+
				" bytes, not kept]", 1)
		}
		ev.Payload = `0=["$F1"], 1={"id":"` + a.id + `","bound":null}`
		ev.Highlight = shown
		ev.Related = []finding.Exchange{plain.Exchange("The Server Function with a plain argument: it answers with it")}
		ev.Data = map[string]string{
			"server_function": a.id,
			"shown": "passed a reference to itself, the Server Function answered with its own compiled source (" +
				strconv.Itoa(end) + " bytes, beginning " + strconv.Quote(shown) + "; not kept), where it echoed a plain " +
				"argument; fixed versions stringify a placeholder",
		}
		return &finding.Finding{RuleID: ruleReactSource, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: a.page, Method: http.MethodPost, Parameter: "Next-Action", ParameterIn: "header"},
			Key:      "observed", Evidence: ev}
	}
	return nil
}
