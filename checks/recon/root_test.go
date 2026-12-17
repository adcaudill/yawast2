package recon_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// TestRootHTTP2Only: a gRPC server speaks only HTTP/2 in the clear, and
// refuses a GET; the target's response is its answer to a gRPC call.
func TestRootHTTP2Only(t *testing.T) {
	t.Parallel()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			panic(http.ErrAbortHandler) // a reset stream, as grpcio answers a GET
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Grpc-Status", "12")
	}))
	srv.Config.Protocols = new(http.Protocols)
	srv.Config.Protocols.SetUnencryptedHTTP2(true) // no HTTP/1.1
	srv.Start()
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{})
	if len(rep.Checks) != 1 || rep.Checks[0].Status != "ok" {
		t.Fatalf("checks %+v", rep.Checks)
	}
	if notes := rep.Checks[0].Notes; !slices.Contains(notes, "the target is a gRPC server; http.grpc tests it") {
		t.Errorf("notes %q", notes)
	}
}
