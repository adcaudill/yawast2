package facts_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/inject"
)

// pointsRun records the order its points were tested in, and their answers.
type pointsRun struct {
	mu  *sync.Mutex
	got *[]string
}

func (pointsRun) Meta() engine.Meta {
	return engine.Meta{ID: "test.points", Name: "points", Description: "test fixture", Phase: engine.PhaseActive, Intrusiveness: engine.Safe}
}

func (r pointsRun) Run(ctx context.Context, env *engine.Env) error {
	for ctx, p := range facts.EachPoint(ctx, env) {
		req, err := p.Build(ctx, "x", inject.Replace)
		if err != nil {
			return err
		}
		ex, err := env.HTTP.Do(req)
		r.mu.Lock()
		if err != nil {
			*r.got = append(*r.got, p.URL.Path+" refused")
		} else {
			*r.got = append(*r.got, p.URL.Path+" "+ex.Response.Status[:3])
		}
		r.mu.Unlock()
	}
	return nil
}

// TestEachPointDefers: a route that refuses for a while (Retry-After: 4,
// past the longest pause a point is sent into) is put off; the other
// points are tested meanwhile, and it is tested once it answers again.
func TestEachPointDefers(t *testing.T) {
	t.Parallel()
	opens := time.Now().Add(5 * time.Second)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/export/") && time.Now().Before(opens) {
			w.Header().Set("Retry-After", "4")
			http.Error(w, "Too Many Attempts.", http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte("<html><body>ok</body></html>"))
	}))
	defer srv.Close()
	pt := func(path string) inject.Point {
		u, _ := url.Parse(srv.URL + path)
		return inject.Point{Method: "GET", URL: u, Name: "q", Value: "a", Location: inject.LocQuery}
	}
	var mu sync.Mutex
	var got []string
	seed := enginetest.Seed{Points: []inject.Point{pt("/books/a/export/pdf"), pt("/books/a"), pt("/books/b/export/pdf"), pt("/search")}}
	// The site's root answered first, as in a scan.
	enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, seed, pointsRun{mu: &mu, got: &got})
	mu.Lock()
	defer mu.Unlock()
	joined := strings.Join(got, ", ")
	// Both exports answered in the end; the other points were tested
	// before either was.
	first := strings.Index(joined, "export/pdf 200")
	if !strings.Contains(joined, "/books/a/export/pdf 200") || !strings.Contains(joined, "/books/b/export/pdf 200") ||
		strings.Index(joined, "/search 200") > first || strings.Index(joined, "/books/a 200") > first {
		t.Errorf("tested: %s", joined)
	}
}

// gatedRun tests each point, its reads slow by delay, and records the
// order of the requests the server got.
type gatedRun struct {
	id    string
	delay time.Duration
}

func (g gatedRun) Meta() engine.Meta {
	return engine.Meta{ID: "test." + g.id, Name: g.id, Description: "test fixture", Phase: engine.PhaseActive, Intrusiveness: engine.Intrusive}
}

func (g gatedRun) Run(ctx context.Context, env *engine.Env) error {
	for ctx, p := range facts.EachPoint(ctx, env) {
		if p.Method == "GET" {
			time.Sleep(g.delay)
		}
		req, err := p.Build(ctx, g.id, inject.Replace)
		if err != nil {
			return err
		}
		_, _ = env.HTTP.Do(req)
	}
	return nil
}

// TestEachPointWritesAfterReads: one check's points that write (a form
// that stores) wait for every check's points that only read, so a page
// compared doesn't change under the comparison.
func TestEachPointWritesAfterReads(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var order []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		order = append(order, r.Method)
		mu.Unlock()
		_, _ = w.Write([]byte("<html><body>ok</body></html>"))
	}))
	defer srv.Close()
	read, _ := url.Parse(srv.URL + "/books")
	write, _ := url.Parse(srv.URL + "/books/create")
	seed := enginetest.Seed{Points: []inject.Point{
		{Method: "POST", URL: write, Name: "name", Value: "a", Location: inject.LocForm, Body: url.Values{"name": {"a"}}},
		{Method: "GET", URL: read, Name: "q", Value: "a", Location: inject.LocQuery},
	}}
	enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, seed, gatedRun{id: "fast"}, gatedRun{id: "slow", delay: 300 * time.Millisecond})
	mu.Lock()
	defer mu.Unlock()
	got := strings.Join(order, " ")
	if i, j := strings.LastIndex(got, "GET"), strings.Index(got, "POST"); j < i {
		t.Errorf("a write before a read: %s", got)
	}
}
