package web

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(HTTP2{}) }

const ruleHTTP2Hidden = "http.http2.hidden"

// http2Offered records whether the target offers HTTP/2 in TLS (ALPN),
// for the desync checks.
var http2Offered = engine.NewKey[bool]("http.http2-offered")

// http2Preface is HTTP/2's connection preface and an empty SETTINGS frame.
var http2Preface = append([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), 0, 0, 0, 4, 0, 0, 0, 0, 0)

// HTTP2 finds which HTTP versions the target speaks, including HTTP/2 it
// doesn't offer. Over TLS it offers h2 and http/1.1 in ALPN; when the
// server picks http/1.1 (or nothing), it connects again without ALPN and
// sends HTTP/2's preface, which servers that look for it (Envoy's AUTO
// codec) answer with SETTINGS: HTTP/2 that only a client trying it finds,
// with its own parsing and, behind a front end that downgrades it, its own
// request smuggling, untested by tools that go by ALPN. Over plain HTTP, the
// preface finds HTTP/2 without TLS (h2c, prior knowledge).
type HTTP2 struct{}

func (HTTP2) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.http2",
		Name: "HTTP/2 support",
		Description: "Offers HTTP/2 in TLS (ALPN), and sends HTTP/2's preface without it, and over plain HTTP, to find " +
			"HTTP/2 the server accepts but doesn't offer.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Safe,
		Tags:          []string{"http2", "deployment"},
		Rules:         []string{ruleHTTP2Hidden},
		Observes:      []string{"http2"},
	}
}

func (HTTP2) Run(ctx context.Context, env *engine.Env) error {
	t := env.Target
	if t.Scheme != "http" && t.Scheme != "https" {
		return nil
	}
	if err := env.HTTP.Account(ctx); err != nil {
		return err
	}
	subject := t.Host
	obs := finding.Observation{Kind: "http2", Subject: subject, Data: map[string]string{"scheme": t.Scheme}}
	if t.Scheme == "https" {
		c, proto, err := env.HTTP.DialALPN(ctx, t, []string{"h2", "http/1.1"})
		if err != nil {
			return nil
		}
		_ = c.Close()
		obs.Data["alpn"] = proto
		if proto == "h2" {
			engine.Set(env.KB, http2Offered, true)
			obs.Value = "offered (ALPN)"
			env.Observe(obs)
			return nil
		}
	}
	speaks, answer := http2Speaks(ctx, env)
	switch {
	case speaks && t.Scheme == "https":
		obs.Value = "accepted, not offered"
		env.Observe(obs)
		env.Emit(finding.Finding{RuleID: ruleHTTP2Hidden, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: t.Scheme + "://" + t.Host + "/"},
			Evidence: finding.Evidence{
				Payload: "PRI * HTTP/2.0 (HTTP/2's connection preface), over TLS without ALPN",
				Data: map[string]string{"alpn": obs.Data["alpn"], "answer": answer,
					"shown": "offered h2 and http/1.1 in ALPN, the server chose " + orNone(obs.Data["alpn"]) +
						"; sent HTTP/2's preface without ALPN, it answered with HTTP/2's SETTINGS"},
			}})
	case speaks:
		obs.Value = "h2c (prior knowledge)"
		env.Observe(obs)
	default:
		obs.Value = "not supported"
		env.Observe(obs)
	}
	return nil
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// http2Speaks connects (without ALPN), sends the preface, and reports
// whether the first frame back is SETTINGS, and what came back.
func http2Speaks(ctx context.Context, env *engine.Env) (bool, string) {
	if err := env.HTTP.Account(ctx); err != nil {
		return false, ""
	}
	c, err := env.HTTP.Dial(ctx, env.Target)
	if err != nil {
		return false, ""
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(http2Preface); err != nil {
		return false, ""
	}
	head := make([]byte, 9)
	n, err := io.ReadFull(c, head)
	if err != nil && n == 0 {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return false, "no answer"
		}
		return false, "the connection closed"
	}
	head = head[:n]
	if n == 9 && head[3] == 0x4 && head[4]&0x1 == 0 {
		return true, "an HTTP/2 SETTINGS frame"
	}
	if len(head) >= 5 && string(head[:5]) == "HTTP/" {
		return false, "an HTTP/1.x response"
	}
	return false, "other data"
}
