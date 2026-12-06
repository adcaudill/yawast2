package discovery

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/apidesc"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(WSDL{}) }

const ruleAPIDescription = "http.files.api-description"

// maxWSDLProbes bounds the ?wsdl requests.
const maxWSDLProbes = 10

// soapEndpoint recognizes paths that are likely SOAP endpoints.
var soapEndpoint = regexp.MustCompile(`(?i)\.(?:asmx|svc|jws)$|/(?:services|ws|soap)(?:/|$)`)

// WSDL reads WSDL 1.1 documents, from the collected responses, from --wsdl,
// and (when the scan allows probes) from asking likely SOAP endpoints for
// theirs with ?wsdl (and, for WCF, ?singleWsdl), and makes their SOAP
// operations injection points: each operation's sample envelope, with its
// leaf elements as XML points, so the injection checks test the service.
// Imports on the same host (WCF's ?xsd=xsd0 schemas) are read too.
// Operations named like reads (Get..., Find..., Search...) are tested at
// the default level; others, like other POST requests, at --level
// intrusive. A WSDL found on the site is reported as a published API
// description.
type WSDL struct{}

func (WSDL) Meta() engine.Meta {
	return engine.Meta{
		ID:   "discovery.wsdl",
		Name: "SOAP operations (WSDL)",
		Description: "Reads WSDL documents (found during the scan, given with --wsdl, or requested with ?wsdl from " +
			"likely SOAP endpoints) and turns their SOAP operations into injection points.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Safe,
		Tags:          []string{"discovery", "api", "soap"},
		Rules:         []string{ruleAPIDescription},
		Observes:      []string{"wsdl"},
	}
}

func (WSDL) Run(ctx context.Context, env *engine.Env) error {
	fetch := func(u *url.URL) ([]byte, error) {
		ex, err := env.HTTP.Get(ctx, u.String())
		if err != nil {
			return nil, err
		}
		if ex.Response.StatusCode != 200 || ex.Truncated {
			return nil, fmt.Errorf("%s: %d", u, ex.Response.StatusCode)
		}
		return ex.Body, nil
	}
	for _, d := range env.Settings.WSDLDocs {
		w, err := apidesc.ParseWSDLAt(env.Target, d.Body, fetch)
		if err != nil {
			return fmt.Errorf("--wsdl %s: %w", d.Source, err)
		}
		recordWSDL(env, d.Source, w)
	}

	seen := map[string]bool{}
	read := func(ex *httpx.Exchange) bool {
		u := ex.Request.URL
		if ex.Response.StatusCode != 200 || ex.Truncated || !apidesc.IsWSDL(ex.Body) {
			return false
		}
		key := u.Scheme + "://" + u.Host + u.Path
		if seen[key] {
			return true
		}
		seen[key] = true
		w, err := apidesc.ParseWSDL(u, ex.Body, fetch)
		if err != nil {
			env.Note(fmt.Sprintf("the WSDL at %s could not be read: %v", u, err))
			return true
		}
		recordWSDL(env, u.String(), w)
		ev := ex.Evidence()
		ev.Response.Body = "" // the description; the data summarizes it
		ev.Data = map[string]string{"spec_version": "WSDL 1.1", "title": w.Name, "operations": strconv.Itoa(w.Operations)}
		env.Emit(finding.Finding{RuleID: ruleAPIDescription, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: u.String(), Method: "GET"}, Evidence: ev})
		return true
	}
	pages := facts.SortedPages(env.KB)
	for _, ex := range pages {
		read(ex)
	}
	if !env.Allows(engine.Safe) {
		return nil
	}

	// Ask likely SOAP endpoints for their WSDL.
	var candidates []*url.URL
	known := map[string]bool{}
	for _, ex := range pages {
		u := ex.Request.URL
		if !strings.EqualFold(u.Host, env.Target.Host) || !soapEndpoint.MatchString(u.Path) || known[u.Path] {
			continue
		}
		known[u.Path] = true
		candidates = append(candidates, u)
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].Path < candidates[j].Path })
	probes := 0
	for _, u := range candidates {
		if err := ctx.Err(); err != nil {
			return err
		}
		if seen[u.Scheme+"://"+u.Host+u.Path] {
			continue
		}
		queries := []string{"wsdl"}
		if strings.HasSuffix(strings.ToLower(u.Path), ".svc") {
			queries = []string{"singleWsdl", "wsdl"}
		}
		for _, q := range queries {
			if probes >= maxWSDLProbes {
				env.Note("asked " + strconv.Itoa(maxWSDLProbes) + " likely SOAP endpoints for their WSDL; others were not asked")
				return nil
			}
			probes++
			p := *u
			p.RawQuery, p.Fragment = q, ""
			ex, err := env.HTTP.Get(ctx, p.String())
			if err == nil && read(ex) {
				break
			}
		}
	}
	return nil
}

// recordWSDL adds a document's points and records it as an observation.
func recordWSDL(env *engine.Env, source string, w *apidesc.WSDL) {
	added := facts.AddPoints(env, w.Points...)
	data := map[string]string{
		"namespace": w.Namespace, "operations": strconv.Itoa(w.Operations), "points": strconv.Itoa(added),
		"endpoints": strings.Join(w.Endpoints, ", "),
	}
	if held := len(w.Points) - added; held > 0 {
		data["held_points"] = strconv.Itoa(held) // look destructive; see the check's note
	}
	if len(w.Moved) > 0 {
		data["moved_from"] = strings.Join(w.Moved, ", ")
	}
	if len(w.Skipped) > 0 {
		var why []string
		for reason, n := range w.Skipped {
			why = append(why, fmt.Sprintf("%s: %d", reason, n))
		}
		sort.Strings(why)
		data["skipped"] = strings.Join(why, "; ")
	}
	env.Observe(finding.Observation{Kind: "wsdl", Subject: source, Value: w.Name, Data: data})
}
