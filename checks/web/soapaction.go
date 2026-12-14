package web

import (
	"context"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(SOAPAction{}) }

const ruleSOAPActionSpoof = "http.soap.action-spoofing"

// maxSOAPPairs bounds the operation pairs tried per endpoint.
const maxSOAPPairs = 3

// soapFault recognizes a SOAP fault, 1.1 or 1.2.
var soapFault = regexp.MustCompile(`(?i)<(?:[\w-]+:)?Fault[\s>]`)

// SOAPAction checks for SOAP action spoofing: whether a SOAP endpoint
// lets the operation a request's action names (the SOAPAction header, or
// SOAP 1.2's action parameter) differ from the one its body invokes. A
// gateway or firewall that allows operations by the action, in front of a
// server that dispatches by the body (or the other way around), is then
// passed by naming an allowed operation and invoking another. For an
// endpoint with two operations the WSDL gives, both of which only read
// (by their names), it sends the first's body with the second's action:
// the first's own answer means the server ran the body and ignored the
// action; the second's answer means it ran the action, whatever the body
// said; a fault is the server refusing the mismatch.
type SOAPAction struct{}

func (SOAPAction) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.soap-action",
		Name: "SOAP action spoofing",
		Description: "Sends a read-only SOAP operation's body with another read-only operation's action, and reports a " +
			"server that runs either rather than refusing the mismatch.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"api", "soap"},
		Rules:         []string{ruleSOAPActionSpoof},
	}
}

// soapOp is an operation, the point its sample request is built from, and
// its action.
type soapOp struct {
	name, action string
	p            inject.Point
}

// soapAction is the action a point's requests carry: the SOAPAction
// header, or SOAP 1.2's action parameter.
func soapAction(p inject.Point) string {
	if v := p.Header.Get("SOAPAction"); v != "" {
		return strings.Trim(v, `"`)
	}
	if _, rest, ok := strings.Cut(p.XMLType, `action="`); ok {
		v, _, _ := strings.Cut(rest, `"`)
		return v
	}
	return ""
}

// withAction is req with its action set to action.
func withAction(req *http.Request, action string) {
	if req.Header.Get("SOAPAction") != "" {
		req.Header.Set("SOAPAction", `"`+action+`"`)
		return
	}
	ct := req.Header.Get("Content-Type")
	if i := strings.Index(ct, `action="`); i >= 0 {
		if j := strings.Index(ct[i+8:], `"`); j >= 0 {
			req.Header.Set("Content-Type", ct[:i+8]+action+ct[i+8+j:])
		}
	}
}

func (SOAPAction) Run(ctx context.Context, env *engine.Env) error {
	// Operations by endpoint: those that only read, with an action.
	byEndpoint := map[string][]soapOp{}
	seen := map[string]bool{}
	for _, p := range facts.InjectionPoints(env) {
		if !strings.HasPrefix(p.Source, "wsdl:") || p.Location != inject.LocXML || !p.ReadOnly || len(p.Context) == 0 {
			continue
		}
		name := p.Context[0]
		k := p.URL.String() + "|" + name
		if seen[k] {
			continue
		}
		seen[k] = true
		if a := soapAction(p); a != "" {
			byEndpoint[p.URL.String()] = append(byEndpoint[p.URL.String()], soapOp{name: name, action: a, p: p})
		}
	}
	endpoints := make([]string, 0, len(byEndpoint))
	for e := range byEndpoint {
		endpoints = append(endpoints, e)
	}
	sort.Strings(endpoints)
	for _, e := range endpoints {
		if err := ctx.Err(); err != nil {
			return err
		}
		if f := spoofEndpoint(ctx, env, byEndpoint[e]); f != nil {
			env.Emit(*f)
		}
	}
	return nil
}

// spoofEndpoint tries pairs of an endpoint's operations, and returns the
// finding for the first mismatch the server runs.
func spoofEndpoint(ctx context.Context, env *engine.Env, ops []soapOp) *finding.Finding {
	pairs := 0
	for i := range ops {
		for j := range ops {
			a, b := ops[i], ops[j]
			if i == j || a.action == b.action || !env.AllowsPoint(a.p) {
				continue
			}
			if pairs >= maxSOAPPairs || ctx.Err() != nil {
				return nil
			}
			pairs++
			send := func(action string) *httpx.Exchange {
				req, err := a.p.Build(ctx, a.p.Value, inject.Replace)
				if err != nil {
					return nil
				}
				if action != "" {
					withAction(req, action)
				}
				ex, err := env.HTTP.Do(req)
				if err != nil {
					return nil
				}
				return ex
			}
			ok := func(ex *httpx.Exchange) bool {
				return ex != nil && ex.Response.StatusCode == http.StatusOK && !soapFault.Match(ex.Body)
			}
			r1, r2 := send(""), send("")
			if !ok(r1) || !ok(r2) {
				continue // the operation's own request doesn't work: nothing to compare
			}
			spoofed := send(b.action)
			if !ok(spoofed) {
				continue // refused: a fault, or an error
			}
			cmp := inject.NewComparer(r1, r2)
			aReply := regexp.MustCompile(`<(?:[\w-]+:)?` + regexp.QuoteMeta(a.name) + `(?:Response|Result)?[\s>]`)
			bReply := regexp.MustCompile(`<(?:[\w-]+:)?` + regexp.QuoteMeta(b.name) + `(?:Response|Result)?[\s>]`)
			var behavior string
			switch {
			case cmp.Same(spoofed, r1) && aReply.Match(spoofed.Body):
				behavior = "the body's operation ran: the action is ignored"
			case bReply.Match(spoofed.Body) && !aReply.Match(spoofed.Body):
				behavior = "the action's operation ran: the body is ignored"
			default:
				continue
			}
			ev := spoofed.Evidence()
			ev.Payload = "action " + b.action + " with the body of " + a.name
			ev.Data = map[string]string{"body_operation": a.name, "action": b.action, "action_operation": b.name,
				"behavior": behavior}
			ev.Related = []finding.Exchange{r1.Exchange(a.name + " as described")}
			return &finding.Finding{RuleID: ruleSOAPActionSpoof, Confidence: finding.ConfidenceFirm,
				Location: finding.Location{URL: a.p.URL.String(), Method: http.MethodPost}, Evidence: ev}
		}
	}
	return nil
}
