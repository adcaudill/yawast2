package apps

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/wsconv"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Marimo{}) }

const ruleMarimoTerminal = "app.marimo.cve-2026-39987"

// Marimo checks marimo, the Python notebook, for CVE-2026-39987 (before
// 0.23.0): its terminal WebSocket, /terminal/ws, opens a shell on the
// server without checking the token its other endpoints ask for, so anyone
// who reaches an editing server runs commands. Exploited in the wild.
//
// On marimo asking for its token (the root sends to /auth/login), it opens
// /terminal/ws without one and listens: the connection accepted and the
// shell's first output (its prompt) is the finding. Nothing is typed; the
// connection is closed, and the shell with it. 0.23.0 refuses with 403.
type Marimo struct{}

func (Marimo) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.marimo",
		Name: "marimo terminal without authentication (CVE-2026-39987)",
		Description: "On marimo with its token on, opens /terminal/ws without the token and listens: the shell's prompt means " +
			"anyone runs commands on the server. Nothing is typed.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "marimo", "python", "rce", "auth"},
		Rules:         []string{ruleMarimoTerminal},
	}
}

func (Marimo) Run(ctx context.Context, env *engine.Env) error {
	login, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/auth/login"}).String())
	if err != nil || login.Response.StatusCode != http.StatusOK || !bytes.Contains(login.Body, []byte("<title>marimo")) {
		return nil
	}
	u := env.Target.ResolveReference(&url.URL{Path: "/terminal/ws"})
	talk := wsconv.Converse(ctx, env.HTTP, u, wsconv.Options{Kind: "websocket", Frames: []string{},
		Origin: env.Target.Scheme + "://" + env.Target.Host, Quiet: 2 * time.Second, Listen: 4 * time.Second})
	text := strings.TrimSpace(talk.Text())
	if !talk.Open() || text == "" {
		return nil
	}
	ev := finding.Evidence{}
	if talk.Ex != nil {
		ev = talk.Ex.Evidence()
	}
	ev.Payload = "a WebSocket to /terminal/ws, without the token"
	prompt := text
	if len(prompt) > 120 {
		prompt = prompt[:120]
	}
	ev.Highlight = prompt
	ev.Data = map[string]string{"shown": "marimo opened its terminal WebSocket without the token its login asks for, and the " +
		"server's shell wrote to it (nothing was typed): anyone runs commands on the server", "output": prompt}
	env.Emit(finding.Finding{RuleID: ruleMarimoTerminal, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: u.String(), Method: http.MethodGet}, Evidence: ev})
	return nil
}
