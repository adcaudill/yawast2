package web

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/httpx"
)

func TestJWTForgeryCookieAndIgnoredToken(t *testing.T) {
	t.Parallel()
	enc := base64.RawURLEncoding
	token := enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." +
		enc.EncodeToString([]byte(`{"sub":"alice","exp":4102444800}`)) + "." + enc.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<a href="/account">account</a> <a href="/public">public</a>`)
	})
	// Reads the claims of any well-formed token, never the signature.
	mux.HandleFunc("/account", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("auth")
		if err != nil || strings.Count(c.Value, ".") != 2 || !strings.HasPrefix(c.Value, "eyJ") {
			http.Error(w, "sign in", http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, "account for alice")
	})
	// Doesn't look at the token at all.
	mux.HandleFunc("/public", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "public page") })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	opts := httpx.DefaultOptions()
	opts.Cookie = "theme=dark; auth=" + token
	rep := enginetest.RunWithOptions(t, srv.URL+"/", engine.Safe, engine.Settings{}, opts,
		recon.Root{}, discovery.Crawl{MaxPages: 5}, JWTForgery{})
	got := rules(rep)
	if f := got[ruleJWTUnverified]; len(f) != 1 || f[0].Key != "Cookie auth" || !strings.HasSuffix(f[0].Location.URL, "/account") ||
		len(f[0].Evidence.Related) != 2 {
		t.Errorf("signature not verified: %+v", f)
	}
	if len(rep.Findings) != 1 {
		t.Errorf("findings: %v", enginetest.RuleIDs(rep))
	}
}
