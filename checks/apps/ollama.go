package apps

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Ollama{}) }

const ruleOllamaFiles = "app.ollama.cve-2024-39719"

// ollamaMissing is the error Ollama's create gives for a modelfile path
// that doesn't exist.
const ollamaMissing = "no such file or directory"

// Ollama checks an Ollama server for CVE-2024-39719 (through 0.5.4): its
// API, with no authentication, creates a model from a modelfile at a
// path on the server (the path field of /api/create), and its error says
// whether the file exists, so anyone maps the server's files.
//
// On Ollama (its root answers "Ollama is running"), it asks /api/create
// for a model from /etc/passwd and from a file that doesn't exist: the
// second answered "no such file or directory" and the first not (a
// modelfile that doesn't parse) is the finding. Neither creates a model.
// 0.5.5 no longer reads a path.
type Ollama struct{}

func (Ollama) Meta() engine.Meta {
	return engine.Meta{
		ID:   "apps.ollama",
		Name: "Ollama file existence disclosure (CVE-2024-39719)",
		Description: "On Ollama, asks /api/create for models from /etc/passwd and from a file that doesn't exist: " +
			"different errors mean anyone learns which files the server has. No model is created.",
		Phase:         engine.PhaseActive,
		Intrusiveness: engine.Safe,
		Tags:          []string{"apps", "ollama", "ai", "information-disclosure"},
		Rules:         []string{ruleOllamaFiles},
	}
}

func (Ollama) Run(ctx context.Context, env *engine.Env) error {
	root, err := env.HTTP.Get(ctx, env.Target.ResolveReference(&url.URL{Path: "/"}).String())
	if err != nil || !strings.Contains(string(root.Body), "Ollama is running") {
		return nil
	}
	name := "yawast-" + strings.ToLower(inject.Letters(8))
	create := func(path string) *httpx.Exchange {
		body, _ := json.Marshal(map[string]any{"name": name, "path": path, "stream": false})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, env.Target.ResolveReference(&url.URL{Path: "/api/create"}).String(), bytes.NewReader(body))
		if err != nil {
			return nil
		}
		req.Header.Set("Content-Type", "application/json")
		ex, err := env.HTTP.Do(req)
		if err != nil {
			return nil
		}
		return ex
	}
	missingPath := "/etc/yw" + strings.ToLower(inject.Letters(10))
	missing := create(missingPath)
	if missing == nil || !strings.Contains(string(missing.Body), ollamaMissing) {
		return nil
	}
	present := create("/etc/passwd")
	if present == nil || strings.Contains(string(present.Body), ollamaMissing) || !strings.Contains(string(present.Body), `"error"`) {
		return nil
	}
	ev := present.Evidence()
	ev.Payload = `{"path":"/etc/passwd"}`
	ev.Related = append(ev.Related, missing.Exchange("A file that doesn't exist: "+missingPath))
	ev.Data = map[string]string{"shown": "/api/create read /etc/passwd as a modelfile (its error is that the file doesn't " +
		"parse) and said a made-up file doesn't exist: anyone learns which files the server has"}
	env.Emit(finding.Finding{RuleID: ruleOllamaFiles, Confidence: finding.ConfidenceCertain,
		Location: finding.Location{URL: env.Target.ResolveReference(&url.URL{Path: "/api/create"}).String(), Method: http.MethodPost,
			Parameter: "path", ParameterIn: "body"}, Evidence: ev})
	return nil
}
