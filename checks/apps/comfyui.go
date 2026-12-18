package apps

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"regexp"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(ComfyUIManager{}) }

const ruleComfyUIManager = "app.comfyui.cve-2025-67303"

var comfySecurityLevel = regexp.MustCompile(`(?m)^security_level\s*=\s*\S+`)

// ComfyUIManager checks ComfyUI-Manager for CVE-2025-67303 (before 3.38):
// it keeps its config.ini in user/default/, which ComfyUI's /userdata/ API
// reads and writes without credentials, so anyone lowers security_level to
// weak and installs a custom node from any git URL: code on the server.
//
// On ComfyUI (its /system_stats), it reads
// /userdata/ComfyUI-Manager%2Fconfig.ini: the manager's configuration (its
// security_level) served is the finding. It reads; it doesn't write.
// Validated on Manager 3.37 and 3.39.1 in test/labs/comfyui.
type ComfyUIManager struct{}

func (ComfyUIManager) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.comfyui-manager",
		Name: "ComfyUI-Manager configuration exposed (CVE-2025-67303)",
		Description: "On ComfyUI, reads ComfyUI-Manager's config.ini through /userdata/: served means anyone can " +
			"rewrite its security level and install custom nodes. Reads only.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "comfyui", "python", "ai", "rce"},
		Rules:         []string{ruleComfyUIManager},
	}
}

func (ComfyUIManager) Run(ctx context.Context, env *engine.Env) error {
	st, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/system_stats"}).String())
	if err != nil || st.Response.StatusCode != http.StatusOK || !bytes.Contains(st.Body, []byte(`"comfyui_version"`)) {
		return nil
	}
	req, err := rawRequest(ctx, env, http.MethodGet, "/userdata/ComfyUI-Manager%2Fconfig.ini", "")
	if err != nil {
		return nil
	}
	ex, err := env.HTTP.Do(req)
	if err != nil || ex.Response.StatusCode != http.StatusOK {
		return nil
	}
	m := comfySecurityLevel.Find(ex.Body)
	if m == nil {
		return nil
	}
	ev := ex.Evidence()
	ev.Payload = "/userdata/ComfyUI-Manager%2Fconfig.ini"
	ev.Highlight = string(m)
	ev.Data = map[string]string{"shown": "ComfyUI-Manager's config.ini was served from /userdata/ without credentials " +
		"(and /userdata/ takes writes the same way)"}
	env.Emit(finding.Finding{RuleID: ruleComfyUIManager, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: env.Target.ResolveReference(&url.URL{Path: "/userdata/"}).String(), Method: http.MethodGet,
			Parameter: "file", ParameterIn: "path"},
		Evidence: ev})
	return nil
}
