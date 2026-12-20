package apps

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var langflowRaise = regexp.MustCompile(`raise Exception\('([^']+)'\+str\((\d+)\*(\d+)\)\)`)

// langflowSite is Langflow at version; vulnerable runs the decorator.
func langflowSite(version string, vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/version":
			fmt.Fprintf(w, `{"version":%q,"package":"Langflow"}`, version)
		case "/api/v1/validate/code":
			if !vulnerable {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"detail":"An API key must be passed as query or header"}`)
				return
			}
			b, _ := io.ReadAll(r.Body)
			var req struct{ Code string }
			_ = json.Unmarshal(b, &req)
			errs := []string{}
			if m := langflowRaise.FindStringSubmatch(req.Code); m != nil {
				a, _ := strconv.Atoi(m[2])
				c, _ := strconv.Atoi(m[3])
				errs = append(errs, fmt.Sprintf("%s%d", m[1], a*c))
			}
			out, _ := json.Marshal(map[string]any{"imports": map[string]any{"errors": []string{}}, "function": map[string]any{"errors": errs}})
			_, _ = w.Write(out)
		default:
			fmt.Fprint(w, "<html>Langflow</html>")
		}
	})
}

func TestLangflow(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		version    string
		vulnerable bool
		want       bool
	}{{"1.2.0", true, true}, {"1.2.0", false, false}, {"1.3.0", true, false}} {
		srv := httptest.NewServer(langflowSite(tt.version, tt.vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Langflow{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleLangflowValidate
		if got != tt.want {
			t.Errorf("%+v: %v", tt, rep.Findings)
		}
	}
}

// langflowModuleRaise is the exception a posted component's module raises.
var langflowModuleRaise = regexp.MustCompile(`raise Exception\('([^']+)'\+str\((\d+)\*(\d+)\)\)`)

// TestLangflowPublic: at intrusive, where auto_login hands out a token, a
// public flow build that loads the posted component (its exception in the
// events) is CVE-2026-33017, and the flow made is deleted; a build that
// keeps the stored flow isn't reported.
func TestLangflowPublic(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		var mu sync.Mutex
		events, deleted := "", false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/api/v1/version":
				fmt.Fprint(w, `{"version":"1.8.1","package":"Langflow"}`)
			case r.URL.Path == "/api/v1/auto_login":
				fmt.Fprint(w, `{"access_token":"tok1"}`)
			case r.URL.Path == "/api/v1/flows/" && r.Method == http.MethodPost && r.Header.Get("Authorization") == "Bearer tok1":
				w.WriteHeader(http.StatusCreated)
				fmt.Fprint(w, `{"id":"f-1"}`)
			case r.URL.Path == "/api/v1/flows/f-1" && r.Method == http.MethodDelete:
				mu.Lock()
				deleted = true
				mu.Unlock()
				fmt.Fprint(w, `{}`)
			case r.URL.Path == "/api/v1/build_public_tmp/f-1/flow":
				b, _ := io.ReadAll(r.Body)
				mu.Lock()
				events = `{"event": "end"}`
				if m := langflowModuleRaise.FindSubmatch(b); m != nil && vulnerable {
					a, _ := strconv.Atoi(string(m[2]))
					c, _ := strconv.Atoi(string(m[3]))
					events = fmt.Sprintf(`{"event": "error", "data": {"text": "Error creating class. Exception(%s%d)."}}`, m[1], a*c)
				}
				mu.Unlock()
				fmt.Fprint(w, `{"job_id":"j-1"}`)
			case r.URL.Path == "/api/v1/build/j-1/events" && r.Header.Get("Authorization") == "Bearer tok1":
				mu.Lock()
				fmt.Fprint(w, events)
				mu.Unlock()
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, Langflow{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleLangflowPublic)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
		mu.Lock()
		if !deleted {
			t.Errorf("vulnerable %v: the flow wasn't deleted", vulnerable)
		}
		mu.Unlock()
	}
}

// TestLangflowAutoLogin: a Langflow whose auto_login hands out a token that
// validate/code runs code for is CVE-2026-0770; one with auto-login off
// (no token) isn't reported.
func TestLangflowAutoLogin(t *testing.T) {
	t.Parallel()
	for _, autoLogin := range []bool{true, false} {
		code := langflowSite("1.9.0", true)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/auto_login":
				if !autoLogin {
					http.Error(w, `{"detail":"Auto login is disabled"}`, http.StatusBadRequest)
					return
				}
				fmt.Fprint(w, `{"access_token":"lab-token","token_type":"bearer"}`)
			case "/api/v1/validate/code":
				if r.Header.Get("Authorization") != "Bearer lab-token" {
					http.Error(w, `{"detail":"No authentication credentials provided"}`, http.StatusForbidden)
					return
				}
				code.ServeHTTP(w, r)
			default:
				code.ServeHTTP(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Langflow{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleLangflowAutoCode)) == 1; got != autoLogin {
			t.Errorf("auto-login %v: %v", autoLogin, rep.Findings)
		}
	}
}
