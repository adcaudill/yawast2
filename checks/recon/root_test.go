package recon_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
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

// pagesSeen records the pages the knowledge base holds.
type pagesSeen struct{ got *[]string }

func (pagesSeen) Meta() engine.Meta {
	return engine.Meta{ID: "test.pages", Name: "pages", Description: "test fixture", Phase: engine.PhaseActive}
}

func (c pagesSeen) Run(_ context.Context, env *engine.Env) error {
	for _, ex := range facts.SortedPages(env.KB) {
		*c.got = append(*c.got, fmt.Sprintf("%d %s", ex.Response.StatusCode, ex.Request.URL.Path))
	}
	return nil
}

// TestRootFollowsRedirects: a target redirecting within its origin (XWiki's
// root to its home page) has the page it leads to among the pages, the
// root kept as its own answer; a redirect to another host isn't followed.
func TestRootFollowsRedirects(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/app/", http.StatusFound) })
	mux.HandleFunc("/app/{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/app/home", http.StatusFound) })
	mux.HandleFunc("/app/home", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>home</html>") })
	mux.HandleFunc("/away", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://other.invalid/", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	var got []string
	enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{}, pagesSeen{got: &got})
	if want := []string{"302 /", "302 /app/", "200 /app/home"}; !slices.Equal(got, want) {
		t.Errorf("pages %q, want %q", got, want)
	}
	got = nil
	enginetest.Run(t, srv.URL+"/away", engine.Passive, recon.Root{}, pagesSeen{got: &got})
	if want := []string{"302 /away"}; !slices.Equal(got, want) {
		t.Errorf("off-site: pages %q, want %q", got, want)
	}
}

// TestRootWSMan: a WS-Management server that closes the connection on a GET
// (OMI) is fetched by an Identify posted to /wsman.
func TestRootWSMan(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/wsman" {
			panic(http.ErrAbortHandler)
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		_, _ = io.WriteString(w, "<s:Envelope><s:Body><wsmid:IdentifyResponse/></s:Body></s:Envelope>")
	}))
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Passive, recon.Root{})
	if len(rep.Checks) != 1 || rep.Checks[0].Status != "ok" {
		t.Fatalf("checks %+v", rep.Checks)
	}
	if notes := rep.Checks[0].Notes; !slices.Contains(notes, "the target is a WS-Management server (it answered an Identify at /wsman); apps.omi tests it") {
		t.Errorf("notes %q", notes)
	}
}
