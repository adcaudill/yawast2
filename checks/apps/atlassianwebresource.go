package apps

import (
	"bytes"
	"context"
	"net/http"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// atlassianFile is a file an Atlassian product serves only through a flaw:
// the path that reaches it, the same file asked directly (refused), and a
// marker in it. The files are deployment descriptors, read only to show
// they're served; their contents aren't kept.
type atlassianFile struct {
	rule, raw, direct, marker, name string
}

// atlassianGet asks raw as written, without gzip: asked for gzip, Atlassian's
// products compress these files but keep the plain Content-Length, and the
// read waits for bytes that never come.
func atlassianGet(ctx context.Context, env *engine.Env, raw string) *httpx.Exchange {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, env.Target.Scheme+"://"+env.Target.Host+"/", nil)
	if err != nil {
		return nil
	}
	req.URL.Opaque = raw
	req.Header.Set("Accept-Encoding", "identity")
	ex, err := env.HTTP.Do(req)
	if err != nil {
		return nil
	}
	return ex
}

// atlassianRead reports f, served through its path where the direct request
// is refused, as how says.
func atlassianRead(ctx context.Context, env *engine.Env, f atlassianFile, how string) {
	direct := atlassianGet(ctx, env, f.direct)
	if direct == nil || bytes.Contains(direct.Body, []byte(f.marker)) {
		return // served anyway: nothing to tell
	}
	ex := atlassianGet(ctx, env, f.raw)
	if ex == nil || ex.Response.StatusCode != http.StatusOK || !bytes.Contains(ex.Body, []byte(f.marker)) {
		return
	}
	ev := ex.Evidence()
	ev.Payload = f.raw
	ev.Highlight = f.marker
	if ev.Response != nil {
		ev.Response.Body = "(" + f.name + ": not kept)"
	}
	ev.Related = append(ev.Related, direct.Exchange(f.direct+" asked directly: refused"))
	ev.Data = map[string]string{"shown": f.name + " served without a session " + how + "; asked directly, it's refused (" +
		direct.Response.Status + ")"}
	origin := env.Target.Scheme + "://" + env.Target.Host
	env.Emit(finding.Finding{RuleID: f.rule, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: origin + f.raw[:bytes.LastIndexByte([]byte(f.raw), '/')+1], Method: http.MethodGet,
			Parameter: "path", ParameterIn: "path"}, Evidence: ev})

}

// webResourceHow describes CVE-2026-21589's path.
const webResourceHow = "through a web resource's download path, '::' standing for '/' (CVE-2026-21589)"
