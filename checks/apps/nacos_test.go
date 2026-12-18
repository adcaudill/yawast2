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

// nacosSite is Nacos with authentication off (open), on (refusing), or on
// but skipped for User-Agent: Nacos-Server (bypass).
func nacosSite(open, bypass bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/nacos/":
			fmt.Fprint(w, "<html><title>Nacos</title></html>")
		case "/nacos/v1/auth/roles":
			if open || (bypass && r.Header.Get("User-Agent") == "Nacos-Server") {
				fmt.Fprint(w, `{"totalCount":1,"pageNumber":1,"pagesAvailable":1,"pageItems":[{"role":"ROLE_ADMIN","username":"nacos"}]}`)
				return
			}
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"status":403,"error":"Forbidden","message":"unknown user!"}`)
		default:
			http.NotFound(w, r)
		}
	})
}

func TestNacos(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		open, bypass bool
		want         string
	}{{true, false, ruleNacosNoAuth}, {false, true, ruleNacosUABypass}, {false, false, ""}} {
		srv := httptest.NewServer(nacosSite(tt.open, tt.bypass))
		rep := enginetest.Run(t, srv.URL+"/nacos/", engine.Safe, recon.Root{}, Nacos{})
		srv.Close()
		got := ""
		for _, f := range rep.Findings {
			got = f.RuleID
		}
		if got != tt.want {
			t.Errorf("open %v bypass %v: %q, want %q", tt.open, tt.bypass, got, tt.want)
		}
	}
}

var nacosSelect = regexp.MustCompile(`^select (\d+)\*(\d+) from sysibm\.sysdummy1$`)

func TestNacosDerby(t *testing.T) {
	t.Parallel()
	for _, open := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/nacos/":
				fmt.Fprint(w, "<html><title>Nacos</title></html>")
			case "/nacos/v1/cs/ops/derby":
				if m := nacosSelect.FindStringSubmatch(r.URL.Query().Get("sql")); open && m != nil {
					a, _ := strconv.Atoi(m[1])
					b, _ := strconv.Atoi(m[2])
					fmt.Fprintf(w, `{"code":200,"message":null,"data":[{"1":%d}]}`, a*b)
					return
				}
				w.WriteHeader(http.StatusForbidden)
			default:
				w.WriteHeader(http.StatusForbidden)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/nacos/", engine.Safe, recon.Root{}, Nacos{})
		srv.Close()
		got := len(enginetest.Find(rep, ruleNacosDerby)) == 1
		if got != open {
			t.Errorf("open %v: %v", open, enginetest.RuleIDs(rep))
		}
	}
}
