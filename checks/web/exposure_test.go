package web_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/checks/web"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// j assembles test credentials from parts, so no complete credential-shaped
// string sits in the repository.
func j(parts ...string) string { return strings.Join(parts, "") }

func jwt(header, claims, secret string) string {
	enc := base64.RawURLEncoding
	signed := enc.EncodeToString([]byte(header)) + "." + enc.EncodeToString([]byte(claims))
	if secret == "-" {
		return signed + "."
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(signed))
	return signed + "." + enc.EncodeToString(m.Sum(nil))
}

func TestSecretsSourceMapsJWT(t *testing.T) {
	stripe := j("sk_", "live_", "51HqLmNpQrStUvWxYz0123456789aBcD")
	github := j("ghp_", "R3a1T0k3nV4lu3Abcdefghijklmnopqrstuv")
	weak := jwt(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"42","exp":4102444800}`, "secret")
	unsigned := jwt(`{"alg":"none"}`, `{"sub":"42"}`, "-")
	strong := jwt(`{"alg":"HS256"}`, `{"sub":"1","exp":4102444800}`, "a long random secret nobody would guess 7f3a9c")
	sample := jwt(`{"alg":"HS256"}`, `{"sub":"1234567890"}`, "your-256-bit-secret")

	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "session", Value: weak, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		http.SetCookie(w, &http.Cookie{Name: "legacy", Value: unsigned, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
		// A sample token in a page (from documentation) is not examined.
		fmt.Fprintf(w, `<html><script src="/app.js"></script><script src="/vendor.js"></script>
<a href="/api/me">me</a><pre>%s</pre></html>`, sample)
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprintf(w, "var pay = %q;\n//# sourceMappingURL=app.js.map\n", stripe)
	})
	mux.HandleFunc("/app.js.map", func(w http.ResponseWriter, _ *http.Request) {
		src := fmt.Sprintf("// deploy token: %s\nexport const x = 1;\n", github)
		b, _ := json.Marshal(map[string]any{"version": 3, "sources": []string{"src/app.ts", "src/pay.ts"},
			"sourcesContent": []string{src, "export {}"}, "mappings": "AAAA"})
		_, _ = w.Write(b)
	})
	// No comment: the map is found where build tools put it.
	mux.HandleFunc("/vendor.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, "var v = 1;\n")
	})
	mux.HandleFunc("/vendor.js.map", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"version":3,"sources":["node_modules/lib/index.js"],"mappings":"AAAA"}`)
	})
	mux.HandleFunc("/api/me", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"token":%q}`, strong)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 20, MaxDepth: 2},
		web.JSLibraries{}, web.SourceMaps{}, web.Secrets{}, web.JWT{})
	got := map[string]map[string]string{}
	for _, f := range rep.Findings {
		got[f.RuleID+" "+strings.TrimPrefix(f.Location.URL, srv.URL)+" "+f.Key] = f.Evidence.Data
		if f.Evidence.Response != nil && (strings.Contains(f.Evidence.Response.Body, stripe) || strings.Contains(f.Evidence.Response.Body, github)) {
			t.Errorf("%s: evidence holds an unmasked secret", f.RuleID)
		}
	}
	want := map[string]map[string]string{
		"http.content.secret /app.js Stripe secret key sk_l********aBcD": {"value": "sk_l********aBcD"},
		"http.content.secret /app.js.map GitHub token ghp_********stuv":  {"type": "GitHub token"},
		"js.source-map /app.js.map ":                                     {"maps": "2", "found_by": "comment", "sources": "2", "sources_with_content": "2"},
		"http.jwt.weak-secret / cookie session":                          {"secret": "secret", "alg": "HS256", "claims": "exp, sub"},
		"http.jwt.alg-none / cookie legacy":                              {"alg": "none"},
		"http.jwt.no-expiry / cookie legacy":                             {},
	}
	for k, data := range want {
		g, ok := got[k]
		if !ok {
			t.Errorf("missing %s", k)
			continue
		}
		for dk, dv := range data {
			if g[dk] != dv {
				t.Errorf("%s: %s = %q, want %q", k, dk, g[dk], dv)
			}
		}
	}
	if len(got) != len(want) {
		for k := range got {
			if _, ok := want[k]; !ok {
				t.Errorf("unexpected: %s %v", k, got[k])
			}
		}
	}
}
