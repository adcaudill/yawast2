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

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

const testPasswd = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" //nolint:gosec // a sample /etc/passwd, no credential

// TestRay: a log API that serves ../../etc/passwd (after the stream's
// status byte) is reported; one that refuses it isn't.
func TestRay(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/":
				fmt.Fprint(w, "<html><head><title>Ray Dashboard</title></head></html>")
			case "/nodes":
				fmt.Fprint(w, `{"result":true,"data":{"summary":[{"raylet":{"nodeManagerAddress":"10.0.0.5"}}]}}`)
			case "/api/v0/logs/file":
				q := r.URL.Query()
				if vulnerable && q.Get("node_ip") == "10.0.0.5" && strings.HasSuffix(q.Get("filename"), "etc/passwd") {
					fmt.Fprint(w, "1"+testPasswd)
					return
				}
				fmt.Fprint(w, "0Closing HTTP stream due to internal server error.")
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, Ray{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleRayLogs)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}

// TestMLflow: a registry that takes //etc/ as a source (and not
// file://localhost/etc/) is reported for CVE-2023-2356 only, and the
// models it registered are deleted.
func TestMLflow(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	sources := map[string]string{}
	deleted := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, "<html><head><title>MLflow</title></head></html>")
		case "/version":
			fmt.Fprint(w, "2.3.0")
		case "/ajax-api/2.0/mlflow/registered-models/create":
			fmt.Fprint(w, `{"registered_model":{}}`)
		case "/ajax-api/2.0/mlflow/registered-models/delete":
			deleted++
			fmt.Fprint(w, `{}`)
		case "/ajax-api/2.0/mlflow/model-versions/create":
			if body["source"] != "//etc/" {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"error_code":"INVALID_PARAMETER_VALUE"}`)
				return
			}
			sources[body["name"]] = body["source"]
			fmt.Fprint(w, `{"model_version":{"version":"1"}}`)
		case "/model-versions/get-artifact":
			if sources[r.URL.Query().Get("name")] == "//etc/" && r.URL.Query().Get("path") == "passwd" {
				fmt.Fprint(w, testPasswd)
				return
			}
			http.Error(w, "not found", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, MLflow{})
	if len(enginetest.Find(rep, ruleMLflowSlashes)) != 1 || len(enginetest.Find(rep, ruleMLflowLocalhost)) != 0 {
		t.Errorf("findings: %v", enginetest.RuleIDs(rep))
	}
	mu.Lock()
	defer mu.Unlock()
	if deleted != 2 {
		t.Errorf("deleted %d of the 2 models registered", deleted)
	}
}

// TestSpringCloudConfig: a Config Server that serves the twice-encoded
// name as /etc/passwd's properties is reported; one that refuses it isn't.
func TestSpringCloudConfig(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/application/default":
				fmt.Fprint(w, `{"name":"application","profiles":["default"],"propertySources":[]}`)
			case strings.Contains(r.URL.EscapedPath(), "etc%252Fpasswd") && vulnerable:
				fmt.Fprint(w, `{"name":"..%2Fetc%2Fpasswd#yawast","propertySources":[{"name":"file:/config/x","source":{"root":"x:0:0:root:/root:/bin/bash"}}]}`)
			case strings.Contains(r.URL.EscapedPath(), "etc%252Fpasswd"):
				http.Error(w, `{"status":400,"error":"Bad Request"}`, http.StatusBadRequest)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, SpringCloudConfig{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleSpringCloudConfig)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}

// kafkaUIProduct is the filter kafkaUIFilter sends.
var kafkaUIProduct = regexp.MustCompile(`^(\d+) \* (\d+) == (\d+)$`)

// TestKafkaUI: a message search that evaluates the Groovy filter (the
// message for the true product, none for the false) is reported; one that
// returns nothing for either isn't.
func TestKafkaUI(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/clusters":
				fmt.Fprint(w, `[{"name":"lab","status":"online"}]`)
			case "/api/clusters/lab/topics":
				fmt.Fprint(w, `{"topics":[{"name":"__consumer_offsets","internal":true,"segmentSize":10},{"name":"orders","segmentSize":94}]}`)
			case "/api/clusters/lab/topics/orders/messages":
				fmt.Fprintln(w, `data:{"type":"PHASE"}`)
				m := kafkaUIProduct.FindStringSubmatch(r.URL.Query().Get("q"))
				if vulnerable && m != nil {
					a, _ := strconv.Atoi(m[1])
					b, _ := strconv.Atoi(m[2])
					if p, _ := strconv.Atoi(m[3]); a*b == p {
						fmt.Fprintln(w, `data:{"type":"MESSAGE","message":{"content":"apple"}}`)
					}
				}
				fmt.Fprintln(w, `data:{"type":"DONE"}`)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, KafkaUI{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleKafkaUIGroovy)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}
