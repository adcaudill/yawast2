package apps

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(NginxUIBackup{}) }

const ruleNginxUIBackup = "app.nginx-ui.cve-2026-27944"

// NginxUIBackup checks Nginx UI for CVE-2026-27944 (before 2.3.3): its
// /api/backup endpoint is registered without authentication, so anyone
// downloads a full backup, with the key that decrypts it in the
// X-Backup-Security header: the node secret and every user's credentials
// (and from them, the server's nginx configuration and a shell).
//
// On Nginx UI (its page title), it asks for /api/backup: a zip with that
// header is the finding. The archive and the key aren't kept (the key's
// value is redacted). One GET request. Validated on 2.3.2 and 2.3.3 in
// test/labs/nginx-ui.
type NginxUIBackup struct{}

func (NginxUIBackup) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.nginx-ui",
		Name: "Nginx UI backup without authentication (CVE-2026-27944)",
		Description: "On Nginx UI, asks for /api/backup without credentials: a zip with its decryption key " +
			"(X-Backup-Security) means anyone can take the server's secrets. Neither is kept. One GET request.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "nginx-ui", "go", "auth", "disclosure"},
		Rules:         []string{ruleNginxUIBackup},
	}
}

func (NginxUIBackup) Run(ctx context.Context, env *engine.Env) error {
	nginxUI := false
	for _, ex := range pages(env) {
		if bytes.Contains(ex.Body, []byte("<title>Nginx UI")) {
			nginxUI = true
			break
		}
	}
	if !nginxUI {
		return nil
	}
	u := env.Target.ResolveReference(&url.URL{Path: "/api/backup"}).String()
	ex, err := env.HTTP.Get(ctx, u)
	if err != nil || ex.Response.StatusCode != http.StatusOK || ex.Response.Header.Get("X-Backup-Security") == "" ||
		!strings.Contains(ex.Response.Header.Get("Content-Type"), "zip") {
		return nil
	}
	ev := ex.Evidence()
	if ev.Response != nil {
		ev.Response.Body = "" // the backup: kept out of the report
		if ev.Response.Headers != nil {
			ev.Response.Headers["X-Backup-Security"] = []string{"(redacted: the backup's AES key and IV)"}
		}
	}
	ev.Highlight = "X-Backup-Security"
	ev.Data = map[string]string{"file": ex.Response.Header.Get("Content-Disposition"),
		"shown": "/api/backup sent the full backup and its decryption key without credentials (neither is kept)"}
	env.Emit(finding.Finding{RuleID: ruleNginxUIBackup, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: u, Method: http.MethodGet}, Evidence: ev})
	return nil
}
