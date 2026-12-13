package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/oob"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(OpenProxy{}) }

const (
	ruleOpenProxy     = "http.open-proxy"
	ruleCloudMetadata = "inject.ssrf.cloud-metadata"
)

// OpenProxy checks whether the server forwards requests for other hosts:
// a request whose target is an absolute URL (GET http://example.com/), as
// a client sends to a proxy, and a CONNECT tunnel to another host. An
// origin server answers such a request with its own page; a forward proxy
// (or a reverse proxy that routes by the URL's host) fetches the other
// host's. It reports a response that holds the outside page's text (IANA's
// example domain) that the target's own page and an unreachable host's
// don't; the cloud's metadata index, fetched through it; and, with --oob,
// the server connecting to an out-of-band host it was asked for.
type OpenProxy struct{}

func (OpenProxy) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.open-proxy",
		Name: "Open proxy",
		Description: "Sends requests for other hosts (absolute URLs, and CONNECT) and reports the server fetching an outside " +
			"page, a cloud metadata index, or (with --oob) an out-of-band host for them.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"proxy", "ssrf", "deployment"},
		Rules:         []string{ruleOpenProxy, ruleCloudMetadata},
	}
}

// proxyRequest is a hand-built request for target sent to the server.
func proxyRequest(env *engine.Env, method, requestTarget, host string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nConnection: close\r\n\r\n",
		method, requestTarget, host, env.HTTP.UserAgent())
	return []byte(b.String())
}

// describe is the request as evidence records it: the target's URL (where
// it was sent), with the request line in the payload.
func describe(env *engine.Env, method string) *http.Request {
	u := *env.Target
	return &http.Request{Method: method, URL: &u, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{"User-Agent": {env.HTTP.UserAgent()}}}
}

// fetchesAll returns the first outside page's exchange when fetch got every
// outside page (none of whose text the target shows anyway), nil if not.
func fetchesAll(answered string, fetch func(inject.Outside) *httpx.Exchange) *httpx.Exchange {
	var first *httpx.Exchange
	for _, out := range inject.OutsidePages {
		if out.Has.MatchString(answered) {
			return nil
		}
		ex := fetch(out)
		if ex == nil {
			return nil
		}
		if first == nil {
			first = ex
		}
	}
	return first
}

// outsideURLs lists the outside pages' URLs.
func outsideURLs() string {
	var us []string
	for _, out := range inject.OutsidePages {
		us = append(us, out.URL)
	}
	return strings.Join(us, " and ")
}

// absolute sends GET for u (an absolute URL) to the server.
func absolute(ctx context.Context, env *engine.Env, u string) (*httpx.Exchange, error) {
	pu, err := url.Parse(u)
	if err != nil {
		return nil, err
	}
	return env.HTTP.SendRaw(ctx, env.Target, proxyRequest(env, http.MethodGet, u, pu.Host), describe(env, http.MethodGet))
}

func (OpenProxy) Run(ctx context.Context, env *engine.Env) error {
	// What the server answers anyway: its own page, and the page for a host
	// that can't be reached.
	var seen strings.Builder
	if ex, err := env.HTTP.Get(ctx, env.Target.String()); err == nil {
		seen.Write(ex.Body)
	}
	control := "http://" + inject.Letters(10) + ".invalid/"
	if ex, err := absolute(ctx, env, control); err == nil {
		seen.Write(ex.Body)
	}
	answered := seen.String()

	emit := func(rule string, ex *httpx.Exchange, payload, highlight string, data map[string]string) {
		ev := ex.Evidence()
		ev.Payload, ev.Highlight, ev.Data = payload, highlight, data
		env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: env.Target.String(), Method: ex.Request.Method}, Evidence: ev})
	}

	// The outside pages, by absolute URLs, else through tunnels.
	byURL := func(out inject.Outside) *httpx.Exchange {
		if ex, err := absolute(ctx, env, out.URL); err == nil && out.Has.MatchString(string(ex.Body)) {
			return ex
		}
		return nil
	}
	// tunnels is whether the server agreed to any CONNECT.
	tunnels := false
	tunnel := func(host, path string) *httpx.Exchange {
		_, through, err := env.HTTP.SendRawTunnel(ctx, env.Target,
			proxyRequest(env, http.MethodConnect, host+":80", host+":80"), describe(env, http.MethodConnect),
			proxyRequest(env, http.MethodGet, path, host), describe(env, http.MethodGet))
		if err != nil || through == nil {
			return nil
		}
		tunnels = true
		return through
	}
	byTunnel := func(out inject.Outside) *httpx.Exchange {
		if ex := tunnel(out.Host, "/"); ex != nil && out.Has.MatchString(string(ex.Body)) {
			return ex
		}
		return nil
	}
	first := inject.OutsidePages[0]
	if ex := fetchesAll(answered, byURL); ex != nil {
		emit(ruleOpenProxy, ex, "GET "+first.URL+" HTTP/1.1", first.Has.FindString(string(ex.Body)), map[string]string{
			"technique": "absolute URL", "fetched": outsideURLs(),
			"how": "asked for " + outsideURLs() + " (on unrelated hosting), the server answered with each page's text, " +
				"which its own page and an unreachable host's lack"})
	} else if ex := fetchesAll(answered, byTunnel); ex != nil {
		connect := "CONNECT " + first.Host + ":80 HTTP/1.1"
		emit(ruleOpenProxy, ex, connect, first.Has.FindString(string(ex.Body)), map[string]string{
			"technique": "CONNECT tunnel", "fetched": outsideURLs(),
			"how": "the server agreed to CONNECT to each of " + outsideURLs() + " (on unrelated hosting), and a request sent " +
				"through each tunnel came back with that page"})
	}

	// The cloud's metadata index, through it (and through a tunnel, where
	// the server agreed to one): a proxy that can't reach the internet may
	// still reach the instance's metadata.
	for _, m := range inject.MetadataServices {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if m.Shows(answered) {
			continue
		}
		if ex, err := absolute(ctx, env, m.URL); err == nil && m.Shows(string(ex.Body)) {
			emit(ruleCloudMetadata, ex, "GET "+m.URL+" HTTP/1.1", m.Has[0].FindString(string(ex.Body)), map[string]string{
				"provider": m.Provider, "technique": "open proxy",
				"how": "asked for " + m.URL + " as a proxy is, the server answered with the cloud's instance metadata index"})
			break
		}
		if !tunnels {
			continue
		}
		mu, err := url.Parse(m.URL)
		if err != nil {
			continue
		}
		if ex := tunnel(mu.Host, mu.Path); ex != nil && m.Shows(string(ex.Body)) {
			emit(ruleCloudMetadata, ex, "CONNECT "+mu.Host+":80 HTTP/1.1, then GET "+mu.Path, m.Has[0].FindString(string(ex.Body)),
				map[string]string{"provider": m.Provider, "technique": "CONNECT tunnel",
					"how": "the server agreed to CONNECT to " + mu.Host + ":80, and " + mu.Path + " through the tunnel came back " +
						"with the cloud's instance metadata index"})
			break
		}
	}

	// Out of band: a host of its own for each way of asking.
	if env.Settings.OOB == nil {
		return nil
	}
	for _, how := range []string{"absolute URL", "CONNECT tunnel"} {
		sent := &inject.OOBProbe{}
		var payload string
		host, ok := env.OOBHost(func(is []oob.Interaction) (finding.Finding, bool) {
			return finding.Finding{RuleID: ruleOpenProxy, Confidence: inject.OOBConfidence(is),
				Location: finding.Location{URL: env.Target.String(), Method: http.MethodGet},
				Evidence: inject.OOBEvidence(sent, payload, is, map[string]string{"by": how})}, true
		})
		if !ok {
			return nil
		}
		if how == "absolute URL" {
			payload = "GET http://" + host + "/ HTTP/1.1"
			if ex, err := absolute(ctx, env, "http://"+host+"/"); err == nil {
				sent.Sent(ex)
			}
			continue
		}
		payload = "CONNECT " + host + ":80 HTTP/1.1"
		tunnel, through, err := env.HTTP.SendRawTunnel(ctx, env.Target,
			proxyRequest(env, http.MethodConnect, host+":80", host+":80"), describe(env, http.MethodConnect),
			proxyRequest(env, http.MethodGet, "/", host), describe(env, http.MethodGet))
		if err == nil {
			if through != nil {
				sent.Sent(through)
			} else {
				sent.Sent(tunnel)
			}
		}
	}
	return nil
}
