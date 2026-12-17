package apps

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var hugeGraphRename = regexp.MustCompile(`f\.set\(t, "(yawast-[0-9a-f]+)"\)`)

// hugeGraphSite is HugeGraph Server: its root's service description, and
// /gremlin, whose sandbox refuses system properties unless the script
// renamed its thread (bypassable), always (a sandbox that held), or never
// (no sandbox); or that wants credentials.
func hugeGraphSite(sandbox string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if sandbox == "auth" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"exception":"class jakarta.ws.rs.NotAuthorizedException","message":"Authentication credentials are required"}`)
			return
		}
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `{"service":"hugegraph","version":"1.2.0","apis":["gremlin"]}`)
		case "/gremlin":
			var q struct {
				Gremlin string `json:"gremlin"`
			}
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &q)
			m := hugeGraphRename.FindStringSubmatch(q.Gremlin)
			allowed := sandbox == "none" || (sandbox == "bypassable" && m != nil)
			if !strings.Contains(q.Gremlin, `System.getProperty("user.dir")`) || !allowed {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"exception":"java.lang.SecurityException","message":"Not allowed to access system property(user.dir) via Gremlin"}`)
				return
			}
			v := "/hugegraph-server"
			if m != nil {
				v = m[1] + ":" + v
			}
			fmt.Fprintf(w, `{"status":{"code":200},"result":{"data":[%q]}}`, v)
		default:
			http.NotFound(w, r)
		}
	})
}

func TestHugeGraph(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		sandbox string
		want    int
	}{{"bypassable", 1}, {"none", 1}, {"holds", 0}, {"auth", 0}} {
		srv := httptest.NewServer(hugeGraphSite(tt.sandbox))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 20}, HugeGraph{})
		srv.Close()
		n := 0
		for _, f := range rep.Findings {
			if f.RuleID == ruleHugeGraphGremlin {
				n++
			}
		}
		if n != tt.want {
			t.Errorf("sandbox %s: %d findings, want %d", tt.sandbox, n, tt.want)
		}
	}
}
