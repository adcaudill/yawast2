package web

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// symfonySite is Symfony's fragment handler checking signatures as
// UriSigner does, with secret ("" for fragments off); a valid signature
// for a missing controller is a 500.
func symfonySite(secret string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/8.4.1")
		if r.URL.Path != "/_fragment" || secret == "" {
			http.NotFound(w, r)
			return
		}
		hash := r.URL.Query().Get("_hash")
		signed := "http://" + r.Host + "/_fragment?" + strings.Split(r.URL.RawQuery, "&_hash=")[0]
		m := hmac.New(sha256.New, []byte(secret))
		m.Write([]byte(signed))
		if want := base64.StdEncoding.EncodeToString(m.Sum(nil)); hash == "" || hash != want {
			http.Error(w, "Access Denied", http.StatusForbidden)
			return
		}
		path, _ := url.QueryUnescape(r.URL.Query().Get("_path"))
		http.Error(w, "Unable to find the controller for "+path, http.StatusInternalServerError)
	})
}

func TestSymfonyFragment(t *testing.T) {
	t.Parallel()
	for secret, want := range map[string]bool{"ThisTokenIsNotSoSecretChangeIt": true, "!ChangeMe!": true, "random-lab-secret": false, "": false} {
		srv := httptest.NewServer(symfonySite(secret))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, SymfonyFragment{})
		srv.Close()
		got := false
		for _, f := range rep.Findings {
			got = got || f.RuleID == ruleSymfonySecret
		}
		if got != want {
			t.Errorf("secret %q: reported %v, want %v", secret, got, want)
		}
	}
}
