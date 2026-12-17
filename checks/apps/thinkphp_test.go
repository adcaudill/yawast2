package apps

import (
	"crypto/md5" //nolint:gosec // as the check
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// thinkSite is ThinkPHP whose router (invoke) or request (method) runs the
// function asked for.
func thinkSite(invoke, method bool) http.Handler {
	md := func(s string) string { h := md5.Sum([]byte(s)); return hex.EncodeToString(h[:]) } //nolint:gosec // as the check
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "PHP/7.2.31")
		q, _ := url.ParseQuery(r.URL.RawQuery)
		switch {
		case invoke && strings.Contains(q.Get("s"), "invokefunction") && q.Get("vars[0]") == "md5":
			fmt.Fprint(w, md(q.Get("vars[1][]")))
		case method && q.Get("s") == "captcha" && r.Method == http.MethodPost:
			b, _ := io.ReadAll(r.Body)
			f, _ := url.ParseQuery(string(b))
			if f.Get("_method") == "__construct" {
				fmt.Fprint(w, md(f.Get("server[REQUEST_METHOD]")))
			}
		default:
			fmt.Fprint(w, "<html>ThinkPHP V5</html>")
		}
	})
}

func TestThinkPHP(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		invoke, method bool
		want           string
	}{
		{true, false, "[" + ruleThinkPHPInvoke + "]"},
		{false, true, "[" + ruleThinkPHPMethod + "]"},
		{false, false, "[]"},
	} {
		srv := httptest.NewServer(thinkSite(tt.invoke, tt.method))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, ThinkPHP{})
		srv.Close()
		var got []string
		for _, f := range rep.Findings {
			got = append(got, f.RuleID)
		}
		sort.Strings(got)
		if fmt.Sprint(got) != tt.want {
			t.Errorf("invoke %v method %v: %v, want %s", tt.invoke, tt.method, got, tt.want)
		}
	}
}
