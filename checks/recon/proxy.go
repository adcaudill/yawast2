package recon

import (
	"context"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/stack"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Proxy{}) }

// longHeader is longer than any common front end's limit on a header line
// (nginx 8KB, Apache 8KB, HAProxy 16KB, Cloudflare 32KB, Envoy 60KB), so the
// first server to read the request rejects it.
const longHeader = 66000

// Proxy looks for a reverse proxy in front of the target, and which servers
// the tiers are, by making each answer for itself:
//
//   - a page that doesn't exist is answered by what serves the site,
//     usually the origin (or the application behind it);
//   - a request with an invalid percent-encoding, and one with a header
//     line longer than any front end allows, are rejected by the first
//     server that reads them, the front end;
//   - TRACE, when a server answers it, echoes the request as received:
//     headers a proxy added (Via, X-Forwarded-For, Forwarded, X-Real-IP)
//     show it; and with Max-Forwards: 0, a proxy that honors RFC 9110
//     answers itself instead of forwarding it.
//
// Each answer is recognized by its default error page (or Server header).
// Different servers for the front end and the missing page, or a proxy's
// headers or answer, mean more than one tier. The stack profile uses it: a
// server identified only on one tier no longer rules out another, and a
// server's version is used only for the tier that showed it.
type Proxy struct{}

func (Proxy) Meta() engine.Meta {
	return engine.Meta{
		ID:   "recon.proxy",
		Name: "Reverse proxy",
		Description: "Compares the answers to a missing page, malformed requests (an invalid percent-encoding, an " +
			"over-long header) and TRACE with and without Max-Forwards: 0, to find a reverse proxy in front of the " +
			"target and which servers the tiers are.",
		Phase:         engine.PhaseDiscovery,
		Intrusiveness: engine.Safe,
		Tags:          []string{"recon", "proxy"},
		Observes:      []string{"proxy"},
		// Always run: its answers (the origin's and the front end's default
		// error pages) are the stack evidence that decides which checks
		// apply, whichever others were selected. It never fails the scan.
		Required: true,
	}
}

// proxyAnswer is one probe's answer, and the component it names.
type proxyAnswer struct {
	probe          string
	ex             *httpx.Exchange
	dim, value, by string // the component, and how it was recognized
}

func (Proxy) Run(ctx context.Context, env *engine.Env) error {
	t := env.Target
	if t.Scheme != "http" && t.Scheme != "https" {
		return nil
	}
	missing := "/yw" + strings.ToLower(inject.Letters(10))
	// origin says the answer is from what serves pages: a proxy's headers
	// on it (a CDN's, on everything) don't name it.
	raw := func(probe string, origin bool, line string, extra ...string) proxyAnswer {
		var b strings.Builder
		b.WriteString(line + "\r\nHost: " + t.Host + "\r\nUser-Agent: " + env.HTTP.UserAgent() + "\r\nAccept: */*\r\n")
		for _, h := range extra {
			b.WriteString(h + "\r\n")
		}
		b.WriteString("Connection: close\r\n\r\n")
		method, rest, _ := strings.Cut(line, " ")
		path, _, _ := strings.Cut(rest, " ")
		// Opaque, so a path that doesn't parse (/yw%zz) is kept as sent; with
		// the host in it, as a URL without one prints as "http:/yw%zz".
		u := &url.URL{Scheme: t.Scheme, Host: t.Host, Opaque: "//" + t.Host + path}
		req := &http.Request{Method: method, URL: u, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{}}
		ex, err := env.HTTP.SendRaw(httpx.Anonymous(ctx), t, []byte(b.String()), req)
		a := proxyAnswer{probe: probe}
		if err != nil {
			return a
		}
		// For evidence, a URL (the raw path isn't one), on a copy: the
		// client may already have shared ex (a server error), and others
		// read it concurrently.
		c, r := *ex, *ex.Request
		r.URL = &url.URL{Scheme: t.Scheme, Host: t.Host, Path: "/"}
		c.Request = &r
		ex = &c
		a.ex = ex
		a.by, a.dim, a.value = stack.ErrorPageComponent(ex.Body)
		if a.value == "" {
			a.dim, a.value, a.by = stack.ServerComponent(ex.Response.Header, !origin)
		}
		return a
	}
	page := raw("a missing page", true, "GET "+missing+" HTTP/1.1")
	badEnc := raw("an invalid percent-encoding", false, "GET /yw%zz HTTP/1.1")
	long := raw("an over-long header", false, "GET / HTTP/1.1", "X-Yw-Padding: "+strings.Repeat("a", longHeader))
	trace := raw("TRACE", false, "TRACE / HTTP/1.1")
	traceMF := raw("TRACE with Max-Forwards: 0", false, "TRACE / HTTP/1.1", "Max-Forwards: 0")

	// The answers are evidence for the stack profile: default error pages
	// name the server that sent them.
	for _, a := range []proxyAnswer{page, badEnc, long} {
		if a.ex != nil && a.ex.Response.StatusCode >= 400 {
			engine.Append(env.KB, facts.ErrorPages, a.ex)
		}
	}
	info := facts.ProxyInfo{}
	var evidence []string
	// The front end: what rejected a malformed request. The over-long
	// header first: every front end rejects it itself, where some pass an
	// invalid percent-encoding on (HAProxy, Envoy).
	for _, a := range []proxyAnswer{long, badEnc} {
		if a.value != "" && info.Front == "" {
			info.Front, info.FrontDim = a.value, a.dim
			evidence = append(evidence, "front end "+a.value+": its answer to "+a.probe+" ("+a.by+")")
		}
	}
	// The origin, by its error page; by a Server header only when it names
	// another server than the front end's (a front end such as nginx
	// replaces the origin's Server header with its own).
	if page.value != "" && (!strings.HasPrefix(page.by, "Server: ") || page.value != info.Front) {
		info.Origin, info.OriginDim = page.value, page.dim
		evidence = append(evidence, "a missing page answered by "+page.value+" ("+page.by+")")
	}
	if info.Front != "" && info.Origin != "" && info.Front != info.Origin {
		info.Proxied = true
	}
	// TRACE echoes what the server received.
	if trace.ex != nil && trace.ex.Response.StatusCode == http.StatusOK && strings.Contains(trace.ex.Response.Header.Get("Content-Type"), "message/http") {
		if added := proxyHeaders(trace.ex.Body); len(added) > 0 {
			info.Proxied = true
			evidence = append(evidence, "TRACE echoed headers a proxy added: "+strings.Join(added, ", "))
		}
	}
	// A proxy honoring Max-Forwards: 0 answers TRACE itself.
	if trace.ex != nil && traceMF.ex != nil && differs(trace, traceMF) {
		info.Proxied = true
		evidence = append(evidence, "TRACE with Max-Forwards: 0 was answered differently ("+describe(traceMF)+") from TRACE ("+describe(trace)+"): a proxy answered it itself")
	}
	info.Evidence = evidence
	engine.Set(env.KB, facts.Proxy, info)

	obs := finding.Observation{Kind: "proxy", Subject: t.Scheme + "://" + t.Host, Items: evidence, Data: map[string]string{}}
	switch {
	case info.Proxied:
		obs.Value = "reverse proxy"
	case info.Front != "" && info.Front == info.Origin:
		obs.Value = "one server seen"
	default:
		obs.Value = "not determined"
	}
	if info.Front != "" {
		obs.Data["front"] = info.Front
	}
	if info.Origin != "" {
		obs.Data["origin"] = info.Origin
	}
	env.Observe(obs)
	return nil
}

// proxyRequestHeaders are headers proxies add to what they forward.
var proxyRequestHeaders = []string{"via", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "forwarded", "x-real-ip",
	"x-forwarded-server", "x-amzn-trace-id", "cf-connecting-ip", "true-client-ip", "x-envoy-external-address"}

// proxyHeaders returns the proxy-added headers in a TRACE echo (which
// yawast's TRACE never sends).
func proxyHeaders(echo []byte) []string {
	var out []string
	for _, line := range strings.Split(string(echo), "\n") {
		name, _, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.ToLower(strings.TrimSpace(name))
		for _, h := range proxyRequestHeaders {
			if name == h {
				out = append(out, strings.TrimSpace(strings.SplitN(line, ":", 2)[0]))
			}
		}
	}
	sort.Strings(out)
	return out
}

// differs reports whether two answers came from different components: a
// different status, or a different recognized component or Server header.
func differs(a, b proxyAnswer) bool {
	if a.ex.Response.StatusCode != b.ex.Response.StatusCode {
		return true
	}
	if a.value != "" && b.value != "" && a.value != b.value {
		return true
	}
	return a.ex.Response.Header.Get("Server") != b.ex.Response.Header.Get("Server")
}

func describe(a proxyAnswer) string {
	s := a.ex.Response.Status
	if v := a.ex.Response.Header.Get("Server"); v != "" {
		s += ", Server: " + v
	} else if a.value != "" {
		s += ", " + a.value
	}
	return s
}
