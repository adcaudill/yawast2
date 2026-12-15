package web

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
	"time"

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

// TestJWTExpiredAccepted: with the token's HMAC secret a common one, a
// server that checks the signature but not exp takes the expired copy; one
// that checks exp doesn't.
func TestJWTExpiredAccepted(t *testing.T) {
	t.Parallel()
	enc := base64.RawURLEncoding
	sign := func(claims string) string {
		s := enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc.EncodeToString([]byte(claims))
		m := hmac.New(sha256.New, []byte("secret"))
		m.Write([]byte(s))
		return s + "." + enc.EncodeToString(m.Sum(nil))
	}
	verify := func(tok string, checkExp bool) bool {
		i := strings.LastIndexByte(tok, '.')
		if i < 0 {
			return false
		}
		m := hmac.New(sha256.New, []byte("secret"))
		m.Write([]byte(tok[:i]))
		if enc.EncodeToString(m.Sum(nil)) != tok[i+1:] {
			return false
		}
		if !checkExp {
			return true
		}
		parts := strings.Split(tok, ".")
		b, _ := enc.DecodeString(parts[1])
		var c struct {
			Exp int64 `json:"exp"`
		}
		return json.Unmarshal(b, &c) == nil && c.Exp > time.Now().Unix()
	}
	for _, c := range []struct {
		path string
		want bool
	}{{"/lax", true}, {"/strict", false}} {
		mux := http.NewServeMux()
		mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintf(w, `<a href="%s">a</a>`, c.path) })
		mux.HandleFunc(c.path, func(w http.ResponseWriter, r *http.Request) {
			if !verify(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), c.path == "/strict") {
				http.Error(w, "sign in", http.StatusUnauthorized)
				return
			}
			fmt.Fprint(w, "account for alice")
		})
		srv := httptest.NewServer(mux)
		opts := httpx.DefaultOptions()
		opts.Headers = http.Header{"Authorization": {"Bearer " + sign(fmt.Sprintf(`{"sub":"alice","exp":%d}`, time.Now().Add(time.Hour).Unix()))}}
		rep := enginetest.RunWithOptions(t, srv.URL+"/", engine.Safe, engine.Settings{}, opts,
			recon.Root{}, discovery.Crawl{MaxPages: 5}, JWTForgery{})
		srv.Close()
		if got := len(rules(rep)[ruleJWTExpiredOK]) == 1; got != c.want {
			t.Errorf("%s: expired accepted %v (findings %v)", c.path, got, enginetest.RuleIDs(rep))
		}
	}
}

// TestJWTNaturalExpiry: the site's own token, with a secret yawast can't
// find, sent again once its exp has passed: a server that doesn't check
// exp still takes it; one that does, with its own "expired" error, doesn't.
// The token lives 20 seconds: the crawl and the forgeries (slow under
// -race) use it while it's valid, and the check then waits it out.
func TestJWTNaturalExpiry(t *testing.T) {
	enc := base64.RawURLEncoding
	old := expiryGrace
	expiryGrace = time.Second
	t.Cleanup(func() { expiryGrace = old })
	const secret = "a-secret-no-list-holds-9f3e1c7b"
	sign := func(claims string) string {
		s := enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc.EncodeToString([]byte(claims))
		m := hmac.New(sha256.New, []byte(secret))
		m.Write([]byte(s))
		return s + "." + enc.EncodeToString(m.Sum(nil))
	}
	for _, c := range []struct {
		path string
		want bool
	}{{"/lax", true}, {"/strict", false}} {
		mux := http.NewServeMux()
		mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintf(w, `<a href="%s">a</a>`, c.path) })
		mux.HandleFunc(c.path, func(w http.ResponseWriter, r *http.Request) {
			tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			i := strings.LastIndexByte(tok, '.')
			m := hmac.New(sha256.New, []byte(secret))
			if i > 0 {
				m.Write([]byte(tok[:i]))
			}
			if i < 0 || enc.EncodeToString(m.Sum(nil)) != tok[i+1:] {
				http.Error(w, "invalid token", http.StatusUnauthorized)
				return
			}
			b, _ := enc.DecodeString(strings.Split(tok, ".")[1])
			var cl struct {
				Exp int64 `json:"exp"`
			}
			if c.path == "/strict" && (json.Unmarshal(b, &cl) != nil || cl.Exp <= time.Now().Unix()) {
				http.Error(w, "token expired", http.StatusUnauthorized)
				return
			}
			fmt.Fprint(w, "account for alice")
		})
		srv := httptest.NewServer(mux)
		opts := httpx.DefaultOptions()
		opts.Headers = http.Header{"Authorization": {"Bearer " + sign(fmt.Sprintf(`{"sub":"alice","exp":%d}`, time.Now().Add(20*time.Second).Unix()))}}
		rep := enginetest.RunWithOptions(t, srv.URL+"/", engine.Safe, engine.Settings{}, opts,
			recon.Root{}, discovery.Crawl{MaxPages: 5}, JWTForgery{})
		srv.Close()
		if got := len(rules(rep)[ruleJWTExpiredOK]) == 1; got != c.want {
			t.Errorf("%s: expired accepted %v (findings %v)", c.path, got, enginetest.RuleIDs(rep))
		}
	}
}

// TestJWTLongLived: a token valid for 90 days is reported; one for an hour
// isn't.
func TestJWTLongLived(t *testing.T) {
	t.Parallel()
	if life, ok := tokenLifetime(map[string]any{"iat": float64(1_700_000_000), "exp": float64(1_700_000_000 + 90*86400)}); !ok || life <= maxTokenLifetime {
		t.Errorf("90 days: %v %v", life, ok)
	}
	if life, ok := tokenLifetime(map[string]any{"iat": float64(1_700_000_000), "exp": float64(1_700_003_600)}); !ok || life > maxTokenLifetime {
		t.Errorf("an hour: %v %v", life, ok)
	}
	if _, ok := tokenLifetime(map[string]any{"exp": float64(1_700_003_600)}); ok {
		t.Error("no iat: judged")
	}
}
