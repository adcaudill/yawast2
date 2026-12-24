package storing_test

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/storing"
)

// mapCheck has the map made.
type mapCheck struct{}

func (mapCheck) Meta() engine.Meta {
	return engine.Meta{ID: "test.map", Name: "map", Description: "test fixture", Phase: engine.PhaseStore, Intrusiveness: engine.Intrusive}
}

func (mapCheck) Run(ctx context.Context, env *engine.Env) error {
	storing.MapOf(ctx, env)
	return nil
}

// TestMapPutsBackSharedRecord: two forms edit one record, so the second
// holds the first's marker when it's sent: the record is still put back.
func TestMapPutsBackSharedRecord(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	text, writes := "my text", 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<a href="/profile">p</a><a href="/quick">q</a>`)
		case "/profile", "/quick":
			if r.Method == http.MethodPost {
				text = r.FormValue("text")
				writes++
			}
			fmt.Fprint(w, `<form method="post" action="`+r.URL.Path+`"><textarea name="text">`+html.EscapeString(text)+`</textarea><button>Save</button></form>`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 10, MaxDepth: 2}, mapCheck{})
	mu.Lock()
	defer mu.Unlock()
	if writes != 4 || text != "my text" {
		t.Errorf("after %d writes (want 4) the record holds %q", writes, text)
	}
}
