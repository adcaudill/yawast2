// Package recon contains checks that establish the baseline view of the target.
package recon

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/grpcx"
	"github.com/adcaudill/yawast2/internal/httpx"
)

func init() { engine.Register(Root{}) }

// Root fetches the target URL and publishes the response for later phases.
type Root struct{}

func (Root) Meta() engine.Meta {
	return engine.Meta{
		ID:            "recon.root",
		Name:          "Fetch target",
		Description:   "Requests the target URL and records the response for analysis by other checks.",
		Phase:         engine.PhaseRecon,
		Intrusiveness: engine.Passive,
		Tags:          []string{"recon"},
		Required:      true,
	}
}

func (Root) Run(ctx context.Context, env *engine.Env) error {
	ex, err := env.HTTP.Get(ctx, env.Target.String())
	if httpx.HTTP2Only(err) && env.Target.Scheme == "http" {
		// A server that speaks only HTTP/2 in the clear (gRPC): every
		// request to it is sent so.
		env.HTTP.PreferHTTP2(env.Target.Host)
		env.Note("the target speaks only HTTP/2 in the clear (h2c, as gRPC servers do); every request to it is sent so")
		ex, err = env.HTTP.Get(ctx, env.Target.String())
	}
	if err != nil {
		// A gRPC server refuses a GET (a reset stream, or HTTP 415): its
		// answer to a gRPC call is the target's response.
		if _, r, perr := grpcx.Probe(ctx, env.HTTP, env.Target); perr == nil {
			env.Note("the target is a gRPC server; http.grpc tests it")
			ex, err = r.Exchange, nil
		}
	}
	if err != nil {
		// A WS-Management server (OMI, on 5985 and 5986) closes the
		// connection on a GET: its answer to an Identify, which the
		// protocol lets anyone send, is the target's response.
		if r := wsmanIdentify(ctx, env); r != nil {
			env.Note("the target is a WS-Management server (it answered an Identify at /wsman); apps.omi tests it")
			ex, err = r, nil
		}
	}
	if err != nil {
		if m := err.Error(); strings.Contains(m, "tls: certificate required") || strings.Contains(m, "tls: bad certificate") ||
			strings.Contains(m, "tls: unknown certificate") {
			return fmt.Errorf("fetching target: %w (the server wants a TLS client certificate: --client-cert)", err)
		}
		return fmt.Errorf("fetching target: %w", err)
	}
	engine.Set(env.KB, facts.Root, ex)
	followRedirects(ctx, env, ex)
	return nil
}

// maxRootRedirects bounds the same-origin redirects followed from the root.
const maxRootRedirects = 3

// followRedirects records, among the pages, where the target's same-origin
// redirects lead (XWiki's root to its home page, Grafana's to /login): the
// checks that recognize a product by its page see it, though the root is
// a redirect and the crawl may not run (a scan of named checks). The root
// stays the target's own answer.
func followRedirects(ctx context.Context, env *engine.Env, ex *httpx.Exchange) {
	for range maxRootRedirects {
		if ex.Response.StatusCode < 300 || ex.Response.StatusCode >= 400 {
			return
		}
		loc, err := ex.Response.Location()
		if err != nil || !strings.EqualFold(loc.Host, env.Target.Host) || !strings.EqualFold(loc.Scheme, env.Target.Scheme) {
			return
		}
		next, err := env.HTTP.Get(ctx, loc.String())
		if err != nil {
			return
		}
		engine.Append(env.KB, facts.Pages, next)
		ex = next
	}
}

// wsmanIdentify is the exchange of a WS-Management Identify posted to the
// target's /wsman, when it is answered as one; otherwise nil.
func wsmanIdentify(ctx context.Context, env *engine.Env) *httpx.Exchange {
	const identify = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" ` +
		`xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"><s:Header/><s:Body><wsmid:Identify/></s:Body></s:Envelope>`
	u := env.Target.ResolveReference(&url.URL{Path: "/wsman"}).String()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(identify))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
	ex, err := env.HTTP.Do(req)
	if err != nil || ex.Response.StatusCode != http.StatusOK || !strings.Contains(string(ex.Body), "IdentifyResponse") {
		return nil
	}
	return ex
}
