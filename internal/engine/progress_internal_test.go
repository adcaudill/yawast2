package engine

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/rules"
)

type busyCheck struct{}

func (busyCheck) Meta() Meta {
	return Meta{ID: "test.busy", Name: "busy", Description: "makes requests", Phase: PhaseActive, Intrusiveness: Safe}
}

func (busyCheck) Run(ctx context.Context, env *Env) error {
	for end := time.Now().Add(300 * time.Millisecond); time.Now().Before(end); {
		if _, err := env.HTTP.Get(ctx, env.Target.String()); err != nil {
			return err
		}
		time.Sleep(5 * time.Millisecond)
	}
	return nil
}

// TestProgress: with debug logging, the progress line names the checks
// running and each one's requests since the last.
func TestProgress(t *testing.T) {
	defer func(d time.Duration) { progressEvery = d }(progressEvery)
	progressEvery = 50 * time.Millisecond
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer srv.Close()
	client, err := httpx.New(httpx.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	cat, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	u, _ := url.Parse(srv.URL + "/")
	_, err = Run(context.Background(), Config{Target: u, Checks: []Check{busyCheck{}}, Catalog: cat, Level: Safe, HTTP: client,
		Log: slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))})
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, l := range strings.Split(buf.String(), "\n") {
		if strings.Contains(l, "msg=progress") && strings.Contains(l, "running=\"test.busy (") && strings.Contains(l, "by_check=\"test.busy ") {
			found = true
		}
	}
	if !found {
		t.Errorf("no progress line naming the check:\n%s", buf.String())
	}
}
