package auth

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func TestSessionTokens(t *testing.T) {
	oldGap := tokenGap
	tokenGap = 20 * time.Millisecond
	t.Cleanup(func() { tokenGap = oldGap })
	var n atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		http.SetCookie(w, &http.Cookie{Name: "sessid", Value: hex.EncodeToString(b), HttpOnly: true}) //nolint:gosec // a test site
		// Not a token: when the visitor came.
		http.SetCookie(w, &http.Cookie{Name: "last_visit", Value: strconv.FormatInt(time.Now().UnixNano(), 10)}) //nolint:gosec // a test site
		fmt.Fprint(w, `<html><a href="/weak">weak</a></html>`)
	})
	// DVWA's weak session IDs page (low): a counter, from a form with
	// nothing to fill in.
	mux.HandleFunc("/weak", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			http.SetCookie(w, &http.Cookie{Name: "weakSession", Value: strconv.FormatInt(n.Add(1), 10)}) //nolint:gosec // a test site
		}
		fmt.Fprint(w, `<html><form method="post"><input type="submit" value="Generate"></form></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 10}, SessionTokens{})
	var got []string
	for _, f := range rep.Findings {
		got = append(got, f.RuleID+" "+f.Location.Parameter+" "+f.Evidence.Data["pattern"])
	}
	if fmt.Sprint(got) != "[auth.session.predictable weakSession counter]" {
		t.Errorf("findings: %v", got)
	}
}
