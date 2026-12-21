package apps

import (
	"context"
	"encoding/xml"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/oob"
	"github.com/adcaudill/yawast2/internal/versions"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Plex{}) }

const (
	rulePlexTimelineSSRF = "app.plex.cve-2026-96652"
	rulePlexURIInjection = "app.plex.cve-2026-96654"
	rulePlexTranscode    = "app.plex.cve-2026-96655"
	rulePlexFileWrite    = "app.plex.cve-2026-96656"
	plexFixed            = "1.43.3.10861"
)

// plexVersionRules are the Plex2Shell CVEs reported from the version: their
// proofs take the owner's token or write a file.
var plexVersionRules = []struct{ rule, shown string }{
	{rulePlexURIInjection, "an encoded URI in an agent search reaches the agent's network fetch, which carries the " +
		"owner's token (not tried: that sends the token away)"},
	{rulePlexTranscode, "the universal transcoder fetches from any host it's given, a proxy into networks only the " +
		"server reaches (not tried)"},
	{rulePlexFileWrite, "the universal transcoder writes where its parameters say, and the server loads code from " +
		"there (not tried: the proof is a write)"},
}

// Plex checks Plex Media Server for the Plex2Shell chain (before
// 1.43.3.10861), exploited widely (CISA KEV) to take servers over.
//
// CVE-2026-96652: /player/timeline/subscribe takes a whole URL as its
// protocol parameter, with any X-Plex-Token, and the server then posts
// its timeline there; the chain points it at the server's own agent
// search to leak the owner's token. The check registers a client
// (/player/proxy/poll, held open), subscribes with protocol=http (accepted
// everywhere), then with a URL under .invalid: accepted too means the URL
// is taken (firm; the fix refuses it, 400). With --oob the URL is on the
// out-of-band host instead, and the server's request to it is the finding
// (certain). Plex posts when the client goes: it drops it 30 seconds
// after the poll ends, so the request comes then (inside the out-of-band
// wait of any longer scan; give a scan of this check alone --oob-wait 45s).
//
// CVE-2026-96654, CVE-2026-96655 and CVE-2026-96656 come from the version
// /identity shows without authentication (firm).
//
// It runs on Plex (/identity's MediaContainer with a machine identifier).
// Validated on 1.43.2.10687 and 1.43.3.10861 in test/labs/plex.
type Plex struct{}

func (Plex) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.plex",
		Name: "Plex Media Server Plex2Shell chain (CVE-2026-96652, CVE-2026-96654, CVE-2026-96655, CVE-2026-96656)",
		Description: "On Plex, subscribes a registered client to the timeline with a URL as its protocol: accepted, where " +
			"the fix refuses it, is CVE-2026-96652 (with --oob, the server's request to the URL). Reports the rest of the " +
			"chain from the version /identity shows.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "plex", "ssrf"},
		Rules:         []string{rulePlexTimelineSSRF, rulePlexURIInjection, rulePlexTranscode, rulePlexFileWrite},
	}
}

type plexIdentity struct {
	XMLName           xml.Name `xml:"MediaContainer"`
	MachineIdentifier string   `xml:"machineIdentifier,attr"`
	Version           string   `xml:"version,attr"`
}

func (Plex) Run(ctx context.Context, env *engine.Env) error {
	ex, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/identity"}).String())
	if err != nil || ex.Response.StatusCode != http.StatusOK {
		return nil
	}
	var id plexIdentity
	if xml.Unmarshal(ex.Body, &id) != nil || id.MachineIdentifier == "" || id.Version == "" {
		return nil
	}
	v, ok := versions.ParseVersion(id.Version)
	fixed, _ := versions.ParseVersion(plexFixed)
	if !ok || versions.Compare(v, fixed) >= 0 {
		return nil
	}
	for _, c := range plexVersionRules {
		ev := ex.Evidence()
		ev.Highlight = `version="` + id.Version + `"`
		ev.Data = map[string]string{"version": id.Version, "fixed": plexFixed, "shown": "Plex Media Server " + id.Version +
			": " + c.shown}
		env.Emit(finding.Finding{RuleID: c.rule, Confidence: finding.ConfidenceFirm,
			Location: finding.Location{URL: ex.Request.URL.String(), Method: http.MethodGet}, Evidence: ev})
	}
	plexTimeline(ctx, env)
	return nil
}

const plexCommon = "deviceClass=pc&protocolCapabilities=playback&protocolVersion=1"

// plexSubscribe registers a client, subscribes it to the timeline with
// protocol, and returns the subscribe's exchange. It doesn't unsubscribe:
// yawast's safety rules hold back any request named for unsubscribing,
// and Plex drops the client itself after 30 seconds without a poll.
func plexSubscribe(ctx context.Context, env *engine.Env, protocol string) *httpx.Exchange {
	cid := "yawast" + strings.ToLower(inject.Token(10))
	send := func(ctx context.Context, path, query string) *httpx.Exchange {
		u := env.Target.ResolveReference(&url.URL{Path: path, RawQuery: query})
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil
		}
		for k, v := range map[string]string{"X-Plex-Token": "yawast", "X-Plex-Client-Identifier": cid,
			"X-Plex-Product": "yawast", "X-Plex-Version": "1", "X-Plex-Platform": "yawast", "X-Plex-Platform-Version": "1",
			"X-Plex-Device": "yawast", "X-Plex-Device-Name": "yawast", "X-Plex-Model": "yawast"} {
			req.Header.Set(k, v)
		}
		ex, err := env.HTTP.Do(req)
		if err != nil {
			return nil
		}
		return ex
	}
	// The poll is held open while the client is subscribed.
	pollCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	go send(pollCtx, "/player/proxy/poll", plexCommon+"&X-Plex-Client-Identifier="+cid)
	select {
	case <-time.After(1500 * time.Millisecond):
	case <-ctx.Done():
		return nil
	}
	ex := send(ctx, "/player/timeline/subscribe", plexCommon+"&protocol="+url.QueryEscape(protocol)+
		"&port=80&commandID=1&X-Plex-Target-Client-Identifier="+cid)
	return ex
}

// plexTimeline tests the timeline's protocol for a URL (CVE-2026-96652).
func plexTimeline(ctx context.Context, env *engine.Env) {
	plain := plexSubscribe(ctx, env, "http")
	if plain == nil || plain.Response.StatusCode != http.StatusOK {
		return // no companion endpoint to tell from
	}
	loc := finding.Location{URL: env.Target.ResolveReference(&url.URL{Path: "/player/timeline/subscribe"}).String(),
		Method: http.MethodGet, Parameter: "protocol", ParameterIn: "query"}
	if env.Settings.OOB != nil {
		sent := &inject.OOBProbe{}
		var payload string
		host, ok := env.OOBHost(func(is []oob.Interaction) (finding.Finding, bool) {
			return finding.Finding{RuleID: rulePlexTimelineSSRF, Confidence: finding.ConfidenceCertain, Location: loc,
				Evidence: inject.OOBEvidence(sent, payload, is, map[string]string{"shown": "subscribed to the timeline with " +
					"a junk X-Plex-Token and a URL as its protocol, the server sent a request to that URL"})}, true
		})
		if ok {
			payload = "protocol=http://" + host + "/yawast"
			sent.Sent(plexSubscribe(ctx, env, "http://"+host+"/yawast"))
			return // the request reports it
		}
	}
	probe := "http://yawast" + strings.ToLower(inject.Token(8)) + ".invalid/"
	ex := plexSubscribe(ctx, env, probe)
	if ex == nil || ex.Response.StatusCode != http.StatusOK {
		return // refused, as fixed
	}
	ev := ex.Evidence()
	ev.Payload = "protocol=" + probe
	ev.Related = append(ev.Related, plain.Exchange("protocol=http, accepted"))
	ev.Data = map[string]string{"shown": "the timeline accepted a URL as its protocol (" + ex.Response.Status + ") from a " +
		"client with a junk X-Plex-Token; the fix refuses one (400)", "note": "--oob confirms it, with the server's " +
		"request to the URL"}
	env.Emit(finding.Finding{RuleID: rulePlexTimelineSSRF, Confidence: finding.ConfidenceFirm, Location: loc, Evidence: ev})
}
