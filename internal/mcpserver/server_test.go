package mcpserver_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/xenon"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	_ "github.com/adcaudill/yawast2/checks/all"
	authcfg "github.com/adcaudill/yawast2/internal/auth"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/mcpserver"
	"github.com/adcaudill/yawast2/internal/scan"
)

func connect(t *testing.T, cfg mcpserver.Config) *mcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv, err := mcpserver.New(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	st, ct := mcp.NewInMemoryTransports()
	go func() { _ = srv.Run(ctx, st) }()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

// call calls a tool and decodes its structured result into out; it returns
// the error text if the tool failed.
func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any, out any) string {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if res.IsError {
		var msg []string
		for _, c := range res.Content {
			if tc, ok := c.(*mcp.TextContent); ok {
				msg = append(msg, tc.Text)
			}
		}
		return strings.Join(msg, " ")
	}
	b, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatalf("%s: %v: %s", name, err, b)
	}
	return ""
}

type scanOut struct {
	ScanID       string `json:"scan_id"`
	Status       string `json:"status"`
	Findings     []map[string]any
	Observations []struct {
		Kind    string
		Subject string
		Data    map[string]string
	}
	Checks []struct{ ID, Status, Reason string }
}

func TestTools(t *testing.T) {
	cs := connect(t, mcpserver.Config{MaxScans: 2, Defaults: scan.Values{"rate": 0.0}})
	tools, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range tools.Tools {
		names = append(names, tool.Name)
		if tool.Name == "scan" {
			b, _ := json.Marshal(tool.InputSchema)
			// Agent options are in the schema; operator and CLI-only ones are not.
			if !strings.Contains(string(b), `"param"`) || strings.Contains(string(b), `"proxy"`) || strings.Contains(string(b), `"login-password"`) {
				t.Errorf("scan schema: %s", b)
			}
		}
	}
	if got := strings.Join(names, ","); !strings.Contains(got, "list_checks") || !strings.Contains(got, "get_finding") {
		t.Errorf("tools: %s", got)
	}

	var checks struct{ Checks []struct{ ID string } }
	call(t, cs, "list_checks", map[string]any{"query": "sql"}, &checks)
	found := false
	for _, c := range checks.Checks {
		found = found || c.ID == "inject.sqli"
	}
	if !found {
		t.Errorf("list_checks sql: %+v", checks)
	}
	var rule struct {
		ID     string
		Checks []string
	}
	if msg := call(t, cs, "explain_rule", map[string]any{"id": "tls.cert.signature-weak"}, &rule); msg != "" || len(rule.Checks) == 0 {
		t.Errorf("explain_rule: %s %+v", msg, rule)
	}
	var opts struct {
		Options []struct {
			Name        string
			Settable    bool
			ServerValue string `json:"server_value"`
		}
	}
	call(t, cs, "list_options", map[string]any{"mode": "web"}, &opts)
	for _, o := range opts.Options {
		if o.Name == "rate" && (o.Settable || o.ServerValue != "0") {
			t.Errorf("rate: %+v", o)
		}
		if strings.HasPrefix(o.Name, "login") {
			t.Errorf("login options are not offered: %s", o.Name)
		}
	}

	var out scanOut
	if msg := call(t, cs, "scan", map[string]any{"target": "https://x.test/", "options": map[string]any{"proxy": "http://evil"}}, &out); !strings.Contains(msg, "set by whoever runs yawast mcp") {
		t.Errorf("operator option: %q", msg)
	}
}

func TestTargetedSQLi(t *testing.T) {
	x := httptest.NewServer(xenon.New(xenon.Options{MaxSleep: 5 * time.Second}))
	defer x.Close()
	cs := connect(t, mcpserver.Config{MaxScans: 2, Defaults: scan.Values{"rate": 0.0}})

	var out scanOut
	if msg := call(t, cs, "scan", map[string]any{
		"target": x.URL + "/product?id=1", "checks": []string{"inject.sqli"},
		"options": map[string]any{"param": []string{"id"}, "time-delay": "1s"},
	}, &out); msg != "" {
		t.Fatal(msg)
	}
	if out.Status != "done" || len(out.Findings) == 0 || out.Findings[0]["parameter"] != "id" {
		t.Fatalf("scan: %+v", out)
	}
	var detail struct {
		Rule        string
		Remediation string
		Request     *struct{ URL string }
	}
	if msg := call(t, cs, "get_finding", map[string]any{"scan_id": out.ScanID, "fingerprint": out.Findings[0]["fingerprint"]}, &detail); msg != "" ||
		detail.Remediation == "" || detail.Request == nil {
		t.Errorf("get_finding: %s %+v", msg, detail)
	}

	// A scan that outlasts wait_seconds is polled with get_scan.
	if msg := call(t, cs, "scan", map[string]any{
		"target": x.URL + "/track?ref=1", "checks": []string{"inject.sqli"}, "level": "intrusive",
		"options": map[string]any{"time-delay": "1s"}, "wait_seconds": 0,
	}, &out); msg != "" || out.Status != "running" {
		t.Fatalf("no wait: %s %+v", msg, out)
	}
	call(t, cs, "get_scan", map[string]any{"scan_id": out.ScanID, "wait_seconds": 120}, &out)
	if out.Status != "done" || len(out.Findings) == 0 {
		t.Errorf("get_scan: %+v", out)
	}
	var list struct{ Scans []struct{ ScanID string } }
	call(t, cs, "list_scans", map[string]any{}, &list)
	if len(list.Scans) != 2 {
		t.Errorf("list_scans: %+v", list)
	}
}

func TestCertificateAlgorithms(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	cs := connect(t, mcpserver.Config{MaxScans: 1})

	var out scanOut
	if msg := call(t, cs, "scan", map[string]any{"mode": "tls", "target": u.Host, "checks": []string{"tls.certificate"}}, &out); msg != "" {
		t.Fatal(msg)
	}
	var sigs []string
	for _, o := range out.Observations {
		if o.Kind == "tls.certificate" {
			sigs = append(sigs, o.Data["signature"]+" / "+o.Data["key"])
		}
	}
	if len(sigs) == 0 || !strings.Contains(sigs[0], "RSA") {
		t.Errorf("certificate observations: %v (%+v)", sigs, out)
	}
}

func TestPolicy(t *testing.T) {
	safe := engine.Safe
	cs := connect(t, mcpserver.Config{MaxScans: 1, Policy: scan.Policy{Allow: []string{"*.example.test"}, MaxLevel: &safe}})
	var out scanOut
	if msg := call(t, cs, "scan", map[string]any{"target": "https://example.com/"}, &out); !strings.Contains(msg, "not allowed") {
		t.Errorf("allowlist: %q", msg)
	}
	if msg := call(t, cs, "scan", map[string]any{"target": "https://a.example.test/", "level": "intrusive"}, &out); !strings.Contains(msg, "maximum") {
		t.Errorf("level cap: %q", msg)
	}
}

// Agents sign in as the operator's accounts by name, only on the hosts
// each lists, and never see the credentials.
func TestAccounts(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer agent-token-xyz" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>hello</body></html>"))
	}))
	defer target.Close()
	accounts := authcfg.Accounts(
		&authcfg.Account{Name: "api", Bearer: ptr(authcfg.NewSecret("agent-token-xyz")), Hosts: []string{"127.0.0.1"}},
		&authcfg.Account{Name: "prod", Form: &authcfg.Form{User: "admin", Password: authcfg.NewSecret("prod-password-1")}, Hosts: []string{"*.example.com"}},
	)
	cs := connect(t, mcpserver.Config{MaxScans: 1, Defaults: scan.Values{"rate": 0.0}, Accounts: accounts})

	tools, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range tools.Tools {
		if tool.Name == "scan" {
			if b, _ := json.Marshal(tool.InputSchema); !strings.Contains(string(b), `"enum":["api","prod"]`) {
				t.Errorf("scan schema: %s", b)
			}
		}
	}
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_accounts", Arguments: map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(res)
	if !strings.Contains(string(b), `"name":"prod"`) || !strings.Contains(string(b), `"user":"admin"`) ||
		strings.Contains(string(b), "prod-password-1") || strings.Contains(string(b), "agent-token-xyz") {
		t.Errorf("list_accounts: %s", b)
	}

	var out scanOut
	if msg := call(t, cs, "scan", map[string]any{"target": target.URL, "accounts": []string{"prod"}}, &out); !strings.Contains(msg, `may not be used on 127.0.0.1`) {
		t.Errorf("an account on a host it doesn't list: %q", msg)
	}
	if msg := call(t, cs, "scan", map[string]any{"target": target.URL, "accounts": []string{"nobody"}}, &out); msg == "" {
		t.Errorf("unknown account: %q", msg)
	}
	if msg := call(t, cs, "scan", map[string]any{"target": target.URL, "accounts": []string{"api"}, "checks": []string{"auth.login"},
		"wait_seconds": 60}, &out); msg != "" {
		t.Fatal(msg)
	}
	signedIn := false
	for _, o := range out.Observations {
		signedIn = signedIn || (o.Kind == "auth.session" && o.Data["account"] == "api")
	}
	if !signedIn {
		t.Errorf("not signed in: %+v", out)
	}
}

func ptr[T any](v T) *T { return &v }
