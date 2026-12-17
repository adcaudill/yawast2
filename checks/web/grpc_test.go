package web_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/web"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/grpcx"
)

// TestGRPC: a cleartext gRPC server without reflection, its schema given as
// --grpc-proto. GetThing wants a token, ListThings doesn't (so it skips
// authentication); DeleteThing must never be called.
func TestGRPC(t *testing.T) {
	t.Parallel()
	proto := filepath.Join(t.TempDir(), "things.proto")
	if err := os.WriteFile(proto, []byte(`syntax = "proto3";
package t.v1;
message Req { string name = 1; }
message Thing { string name = 1; }
service Things {
  rpc GetThing(Req) returns (Thing);
  rpc ListThings(Req) returns (Thing);
  rpc DeleteThing(Req) returns (Thing);
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	fds, err := grpcx.CompileProtos(context.Background(), []string{proto})
	if err != nil {
		t.Fatal(err)
	}
	var deletes atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.Header.Get("Content-Type") == "application/json" {
			// A gateway, in process: no authentication.
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/t.v1.Things/GetThing", "/t.v1.Things/ListThings":
				_, _ = w.Write([]byte(`{"name":"x"}`))
			default:
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"code":5,"message":"Not Found"}`))
			}
			return
		}
		code := 0
		switch r.URL.Path {
		case "/t.v1.Things/GetThing":
			if r.Header.Get("Authorization") != "Bearer real" {
				code = grpcx.Unauthenticated
			}
		case "/t.v1.Things/ListThings":
		case "/t.v1.Things/DeleteThing":
			deletes.Add(1)
		default:
			code = grpcx.Unimplemented
		}
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		if code == 0 {
			_, _ = w.Write(grpcx.Frame([]byte{0x0a, 0x01, 'x'}))
		}
		w.Header().Set("Grpc-Status", fmt.Sprint(code))
	}))
	srv.Config.Protocols = new(http.Protocols)
	srv.Config.Protocols.SetHTTP1(true)
	srv.Config.Protocols.SetUnencryptedHTTP2(true)
	srv.Start()
	defer srv.Close()

	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{GRPCFiles: fds}, web.GRPC{})
	got := enginetest.RuleIDs(rep)
	for _, want := range []string{"http.grpc.plaintext", "http.grpc.unauthenticated", "http.grpc.gateway-exposed",
		"http.grpc.gateway-auth-bypass"} {
		if !slices.Contains(got, want) {
			t.Errorf("no %s in %v", want, got)
		}
	}
	if f := enginetest.Find(rep, "http.grpc.gateway-auth-bypass"); len(f) == 1 &&
		f[0].Evidence.Data["methods"] != "/t.v1.Things/GetThing (gRPC without credentials: UNAUTHENTICATED)" {
		t.Errorf("bypass %q", f[0].Evidence.Data["methods"])
	}
	if slices.Contains(got, "http.grpc.reflection") || slices.Contains(got, "http.grpc.message-size-raised") {
		t.Error("reflection reported on a server without it")
	}
	if f := enginetest.Find(rep, "http.grpc.unauthenticated"); len(f) == 1 &&
		f[0].Evidence.Data["answered"] != "/t.v1.Things/ListThings (OK)" {
		t.Errorf("answered %q", f[0].Evidence.Data["answered"])
	}
	obs := enginetest.Observations(rep, "grpc")
	if len(obs) != 1 || obs[0].Data["schema"] != "--grpc-proto" || obs[0].Data["points"] != "2" ||
		obs[0].Data["not_called"] != "/t.v1.Things/DeleteThing" {
		t.Errorf("observation %+v", obs)
	}
	if deletes.Load() != 0 {
		t.Error("DeleteThing was called")
	}
}

// TestGRPCLimits: at the intrusive level, a server that refuses a 5 MiB
// message but decompresses 8 MiB from a few KiB is reported, through the
// health service (no schema).
func TestGRPCLimits(t *testing.T) {
	t.Parallel()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		code := "12"
		if r.URL.Path == "/grpc.health.v1.Health/Check" && len(body) >= 5 {
			code = "0"
			if body[0] == 0 && len(body) > 5+4<<20 {
				code = "8"
			}
		}
		w.WriteHeader(http.StatusOK)
		w.Header().Set("Grpc-Status", code)
	}))
	srv.Config.Protocols = new(http.Protocols)
	srv.Config.Protocols.SetHTTP1(true)
	srv.Config.Protocols.SetUnencryptedHTTP2(true)
	srv.Start()
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, web.GRPC{})
	if got := enginetest.RuleIDs(rep); !slices.Contains(got, "http.grpc.decompression-unlimited") ||
		slices.Contains(got, "http.grpc.message-size-raised") {
		t.Errorf("rules %v", got)
	}
}
