package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var webminEcho = regexp.MustCompile(`\|echo (\S+)\$\(\((\d+)\*(\d+)\)\)$`)

// webminSite is Webmin at version; backdoored runs old='s command.
func webminSite(version string, backdoored bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "MiniServ/"+version)
		if r.URL.Path == "/password_change.cgi" && r.Method == http.MethodPost {
			_ = r.ParseForm()
			out := ""
			if m := webminEcho.FindStringSubmatch(r.PostForm.Get("old")); backdoored && m != nil {
				a, _ := strconv.Atoi(m[2])
				b, _ := strconv.Atoi(m[3])
				out = fmt.Sprintf("%s%d", m[1], a*b)
			}
			fmt.Fprintf(w, "<h1>Change Password</h1>Failed to change password : The current password is incorrect%s", out)
			return
		}
		fmt.Fprint(w, "<html>Login to Webmin</html>")
	})
}

func TestWebmin(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		version    string
		backdoored bool
		want       bool
	}{{"1.910", true, true}, {"1.910", false, false}, {"1.930", true, false}} {
		srv := httptest.NewServer(webminSite(tt.version, tt.backdoored))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Webmin{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleWebminBackdoor
		if got != tt.want {
			t.Errorf("%+v: %v", tt, rep.Findings)
		}
	}
}
