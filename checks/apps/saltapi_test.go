package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestSaltAPI: an API that takes any hex token for the SSH client (3002)
// is reported; one that refuses it (3002.1), and a site that isn't Salt's,
// aren't.
func TestSaltAPI(t *testing.T) {
	hexToken := regexp.MustCompile(`^[0-9a-f]+$`)
	for _, tt := range []struct {
		name       string
		salt, vuln bool
	}{{"3002", true, true}, {"3002.1", true, false}, {"not salt", false, false}} {
		var runs int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/" && tt.salt:
				fmt.Fprint(w, `{"return": "Welcome", "clients": ["local", "runner", "ssh"]}`)
			case r.URL.Path == "/run":
				runs++
				_ = r.ParseForm()
				if tt.vuln && r.PostForm.Get("client") == "ssh" && hexToken.MatchString(r.PostForm.Get("token")) {
					w.WriteHeader(http.StatusInternalServerError)
					fmt.Fprint(w, `{"status": 500, "return": "An unexpected error occurred"}`)
					return
				}
				http.Error(w, "401 Unauthorized", http.StatusUnauthorized)
			default:
				fmt.Fprint(w, "<html>home</html>")
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, SaltAPI{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleSaltSSHAuth)) == 1; got != tt.vuln || (!tt.salt && runs > 0) {
			t.Errorf("%s: found %v, /run sent %d times", tt.name, got, runs)
		}
	}
}
