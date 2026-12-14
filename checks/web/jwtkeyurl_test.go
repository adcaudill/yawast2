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
	"sync/atomic"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// TestJWTKeyURL: a server that verifies HS256 tokens properly, but fetches
// the key set a token's jku names (and ignores x5u), is found by the jku
// fetch alone (certain); without a session, no key URL is sent.
func TestJWTKeyURL(t *testing.T) {
	t.Parallel()
	enc := base64.RawURLEncoding
	secret := []byte("a-long-random-secret-not-in-any-list-0f9e8d7c")
	signed := enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc.EncodeToString([]byte(`{"sub":"alice","exp":4102444800}`))
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(signed))
	token := signed + "." + enc.EncodeToString(m.Sum(nil))

	for _, withSession := range []bool{true, false} {
		oobSrv := oobtest.New()
		var keyURLs atomic.Int32
		mux := http.NewServeMux()
		mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `<a href="/account">account</a>`) })
		mux.HandleFunc("/account", func(w http.ResponseWriter, r *http.Request) {
			c, err := r.Cookie("auth")
			parts := strings.Split(strings.TrimPrefix(fmt.Sprint(c), "auth="), ".")
			if err != nil || len(parts) != 3 {
				http.Error(w, "sign in", http.StatusUnauthorized)
				return
			}
			var hdr map[string]any
			if b, err := enc.DecodeString(parts[0]); err == nil {
				_ = json.Unmarshal(b, &hdr)
			}
			if jku, ok := hdr["jku"].(string); ok {
				keyURLs.Add(1)
				oobSrv.HitAll(jku, "dns", "192.0.2.70")
				oobSrv.HitAll(jku, "http", "192.0.2.70:45000")
				http.Error(w, "no usable key", http.StatusUnauthorized) // the callback served no key set
				return
			}
			if _, ok := hdr["x5u"]; ok {
				keyURLs.Add(1)
			}
			mac := hmac.New(sha256.New, secret)
			mac.Write([]byte(parts[0] + "." + parts[1]))
			if hdr["alg"] != "HS256" || enc.EncodeToString(mac.Sum(nil)) != parts[2] {
				http.Error(w, "sign in", http.StatusUnauthorized)
				return
			}
			fmt.Fprint(w, "account for alice")
		})
		srv := httptest.NewServer(mux)
		opts := httpx.DefaultOptions()
		opts.Cookie = "auth=" + token
		settings := engine.Settings{}
		if withSession {
			settings = engine.Settings{OOB: oobSrv.Session(t), OOBWait: 200 * time.Millisecond}
		}
		rep := enginetest.RunWithOptions(t, srv.URL+"/", engine.Safe, settings, opts, recon.Root{}, discovery.Crawl{MaxPages: 5}, JWTForgery{})
		got := rules(rep)
		if withSession {
			f := got[ruleJWTKeyURL]
			if len(f) != 1 || f[0].Key != "Cookie auth jku" || f[0].Confidence != finding.ConfidenceCertain ||
				!strings.Contains(f[0].Evidence.Payload, `"jku":"http://`) {
				t.Errorf("jku: %+v", f)
			}
			if len(rep.Findings) != 1 {
				t.Errorf("findings: %v", enginetest.RuleIDs(rep))
			}
		} else if keyURLs.Load() != 0 || len(rep.Findings) != 0 {
			t.Errorf("without a session: %d key URLs sent, findings %v", keyURLs.Load(), enginetest.RuleIDs(rep))
		}
		srv.Close()
		oobSrv.Close()
	}
}
