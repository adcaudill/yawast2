package web_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/adcaudill/yawast2/checks/web"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func rpcServer(t *testing.T, answer func(method string, auth string) string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/rpc" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		var msg struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(b, &msg)
		w.Header().Set("Content-Type", "application/json")
		out := answer(msg.Method, r.Header.Get("Authorization"))
		if out == "" {
			out = `"error":{"code":-32601,"message":"Method not found"}`
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,` + out + `}`))
	}))
}

func TestJSONRPC(t *testing.T) {
	t.Parallel()
	t.Run("aria2 without a secret", func(t *testing.T) {
		t.Parallel()
		srv := rpcServer(t, func(m, _ string) string {
			switch m {
			case "aria2.getVersion":
				return `"result":{"version":"1.37.0"}`
			case "system.listMethods":
				return `"result":["aria2.addUri","aria2.remove"]`
			}
			return ""
		})
		defer srv.Close()
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, web.JSONRPC{})
		got := enginetest.RuleIDs(rep)
		if !slices.Contains(got, "http.jsonrpc.privileged-exposed") || slices.Contains(got, "http.jsonrpc.discovery-exposed") {
			t.Errorf("rules %v", got)
		}
	})
	t.Run("transmission without a password", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/transmission/rpc" {
				http.NotFound(w, r)
				return
			}
			if r.Header.Get("X-Transmission-Session-Id") != "s1" {
				w.Header().Set("X-Transmission-Session-Id", "s1")
				w.WriteHeader(http.StatusConflict)
				return
			}
			_, _ = w.Write([]byte(`{"result":"success","arguments":{"version":"4.0.6"}}`))
		}))
		defer srv.Close()
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, web.JSONRPC{})
		if f := enginetest.Find(rep, "http.jsonrpc.privileged-exposed"); len(f) != 1 || f[0].Evidence.Data["product"] != "Transmission 4.0.6" {
			t.Errorf("findings %+v", enginetest.RuleIDs(rep))
		}
	})
	t.Run("an app", func(t *testing.T) {
		t.Parallel()
		srv := rpcServer(t, func(m, auth string) string {
			switch m {
			case "rpc.discover":
				return `"result":{"openrpc":"1.2.6","methods":[{"name":"notes.search","paramStructure":"by-name",
				  "params":[{"name":"query","schema":{"type":"string"}}]},{"name":"account.getProfile","params":[]}]}`
			case "notes.search":
				return `"result":[]`
			case "account.getProfile":
				if auth == "" {
					return `"error":{"code":-32001,"message":"Unauthorized"}`
				}
				return `"result":{"user":"alice"}`
			}
			return ""
		})
		defer srv.Close()
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, web.JSONRPC{})
		got := enginetest.RuleIDs(rep)
		for _, want := range []string{"http.jsonrpc.discovery-exposed", "http.jsonrpc.unauthenticated", "http.jsonrpc.fake-token-accepted"} {
			if !slices.Contains(got, want) {
				t.Errorf("no %s in %v", want, got)
			}
		}
		obs := enginetest.Observations(rep, "jsonrpc")
		if len(obs) != 1 || obs[0].Data["points"] != "1" || obs[0].Data["discovery"] != "rpc.discover" {
			t.Errorf("observation %+v", obs)
		}
	})
}
