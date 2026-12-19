package apps

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestSolrReplication: a core whose handler records the leader it was
// given and a failed fetch is reported; one that refuses it isn't.
func TestSolrReplication(t *testing.T) { //nolint:paralleltest // shortens solrFetchWait
	old := solrFetchWait
	solrFetchWait = 10 * time.Millisecond
	defer func() { solrFetchWait = old }()
	for _, vulnerable := range []bool{true, false} {
		var mu sync.Mutex
		leader := ""
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/solr/admin/cores":
				fmt.Fprint(w, `{"responseHeader":{"status":0},"status":{"demo":{"name":"demo"}}}`)
			case r.URL.Path == "/solr/demo/replication" && r.URL.Query().Get("command") == "fetchindex":
				if vulnerable {
					mu.Lock()
					leader = r.URL.Query().Get("masterUrl")
					mu.Unlock()
				}
				fmt.Fprint(w, `{"responseHeader":{"status":0},"status":"OK"}`)
			case r.URL.Path == "/solr/demo/replication":
				mu.Lock()
				defer mu.Unlock()
				slave := map[string]any{}
				if leader != "" {
					slave = map[string]any{"masterUrl": leader, "timesFailed": 1, "ERROR": "invalid_leader"}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"details": map[string]any{"isMaster": true, "slave": slave}})
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, SolrReplication{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleSolrReplication)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}

// TestCactiAgent: a release before 1.2.23 whose agent answers with
// X-Forwarded-For: 127.0.0.1 is reported; 1.2.23 isn't, though it
// answers too.
func TestCactiAgent(t *testing.T) {
	t.Parallel()
	for version, want := range map[string]bool{"1.2.22": true, "1.2.23": false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/include/cacti_version":
				fmt.Fprint(w, version)
			case "/remote_agent.php":
				if r.Header.Get("X-Forwarded-For") != "127.0.0.1" {
					fmt.Fprint(w, "FATAL: You are not authorized to use this service")
					return
				}
				fmt.Fprint(w, "[]")
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, CactiAgent{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleCactiAgent)) == 1; got != want {
			t.Errorf("%s: reported %v", version, got)
		}
	}
}

// TestAPISIXBatch: where the Admin API refuses the address, a
// batch-requests plugin that passes X-Real-IP: 127.0.0.1 on (here every
// third try, as APISIX's own header sometimes wins) is reported; one that
// doesn't serve the plugin (2.12.1) isn't.
func TestAPISIXBatch(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		var mu sync.Mutex
		tries := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "openresty")
			switch {
			case r.URL.Path == "/apisix/admin/routes":
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, "<html><center><h1>403 Forbidden</h1></center><hr><center>openresty</center></html>")
			case r.URL.Path == "/apisix/batch-requests" && vulnerable:
				body, _ := io.ReadAll(r.Body)
				status, answer := http.StatusForbidden, "<html>403 Forbidden</html>"
				if strings.Contains(string(body), `"X-Real-IP":"127.0.0.1"`) {
					mu.Lock()
					tries++
					if tries%3 == 0 {
						status, answer = http.StatusOK, `{"count":0,"action":"get","node":{"dir":true}}`
					}
					mu.Unlock()
				}
				_ = json.NewEncoder(w).Encode([]map[string]any{{"status": status, "body": answer}})
			default:
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, `{"error_msg":"404 Route Not Found"}`)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, APISIX{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleAPISIXBatch)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}

// unomiSleep is the delay a vulnerable Unomi's script asks for.
var unomiSleep = regexp.MustCompile(`script::Thread\.sleep\((\d+)\)`)

// TestUnomi: a /context.json that runs a condition's script:: parameter
// (the answer delayed as asked) is reported; one that ignores it isn't.
func TestUnomi(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/context.json" || r.Method != http.MethodPost {
				http.NotFound(w, r)
				return
			}
			body, _ := io.ReadAll(r.Body)
			var req struct {
				SessionID string `json:"sessionId"`
			}
			_ = json.Unmarshal(body, &req)
			if m := unomiSleep.FindSubmatch(body); m != nil && vulnerable {
				ms, _ := strconv.Atoi(string(m[1]))
				time.Sleep(time.Duration(ms) * time.Millisecond)
			}
			fmt.Fprintf(w, `{"profileId":"p-1","sessionId":%q,"profileProperties":null}`, req.SessionID)
		}))
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{TimeDelay: time.Second}, Unomi{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleUnomi)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}

// TestCraftCMS: a conditions/render that builds the FnStream behavior
// (phpcredits printed) is reported; one that refuses the config isn't.
func TestCraftCMS(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Powered-By", "Craft CMS")
			if r.Method != http.MethodPost {
				fmt.Fprint(w, "<html><body>Lab</body></html>")
				return
			}
			_ = r.ParseForm()
			if !vulnerable {
				http.Error(w, "Bad Request", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			if strings.Contains(r.PostForm.Get("config"), "phpcredits") {
				fmt.Fprint(w, "<h1>PHP Credits</h1>")
			}
			fmt.Fprint(w, "<title>Internal Server Error</title>")
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, CraftCMS{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleCraftConditions)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}

// TestTeamCityRPC2: a token path with /RPC2 answered by the REST API (405)
// where it's refused without is reported; one refused both ways isn't.
func TestTeamCityRPC2(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("TeamCity-Node-Id", "MAIN_SERVER")
			switch {
			case r.URL.Path == "/":
				fmt.Fprint(w, "<html><title>TeamCity</title></html>")
			case strings.HasSuffix(r.URL.Path, "/RPC2") && vulnerable:
				w.WriteHeader(http.StatusMethodNotAllowed)
				fmt.Fprint(w, "Not supported request. Metadata: Allow:[DELETE,POST,OPTIONS]")
			default:
				http.Error(w, "Authentication required", http.StatusUnauthorized)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, TeamCity{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleTeamCityRPC2)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
