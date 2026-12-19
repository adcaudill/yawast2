package apps

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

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
