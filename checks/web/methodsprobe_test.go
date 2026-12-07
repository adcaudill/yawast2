package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func TestMethodsProbe(t *testing.T) {
	var mu sync.Mutex
	files := map[string]string{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			if b, ok := files[r.URL.Path]; ok {
				_, _ = w.Write([]byte(b))
				return
			}
			_, _ = w.Write([]byte("home"))
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			files[r.URL.Path] = string(b)
			w.WriteHeader(http.StatusCreated)
		case http.MethodDelete:
			delete(files, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		case "PROPFIND", http.MethodOptions:
			w.WriteHeader(207)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	srv := httptest.NewServer(h)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, MethodsProbe{})
	if f := rules(rep)[rulePutWritable]; len(f) != 1 {
		t.Errorf("put-writable: %v", enginetest.RuleIDs(rep))
	}
	obs := enginetest.Observations(rep, "http.methods")
	if len(obs) != 1 || strings.Join(obs[0].Items, ",") != "OPTIONS,PROPFIND,PUT,DELETE" {
		t.Errorf("accepted: %+v", obs)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(files) != 0 {
		t.Errorf("files left: %v", files)
	}

	// A server that answers any method alike isn't probed.
	any := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer any.Close()
	rep = enginetest.Run(t, any.URL+"/", engine.Intrusive, MethodsProbe{})
	if len(rep.Findings)+len(enginetest.Observations(rep, "http.methods")) != 0 {
		t.Errorf("accept-all server: %v", enginetest.RuleIDs(rep))
	}
}
