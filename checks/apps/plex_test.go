package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
)

// plexSite answers as Plex at version; vulnerable accepts a URL as the
// timeline's protocol from a registered client (the fix answers 400), and
// fetch is called with each accepted protocol.
func plexSite(version string, vulnerable bool, fetch func(string)) http.Handler {
	var mu sync.Mutex
	clients := map[string]bool{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cid := r.Header.Get("X-Plex-Client-Identifier")
		switch r.URL.Path {
		case "/identity":
			fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><MediaContainer size="0" claimed="0" `+
				`machineIdentifier="abc123" version="%s"></MediaContainer>`, version)
		case "/player/proxy/poll":
			mu.Lock()
			clients[cid] = true
			mu.Unlock()
			select { // held open until subscribed, or a while
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
			}
		case "/player/timeline/subscribe":
			mu.Lock()
			ok := clients[cid]
			mu.Unlock()
			protocol := r.URL.Query().Get("protocol")
			if !ok {
				http.NotFound(w, r)
				return
			}
			if strings.Contains(protocol, "://") && !vulnerable {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			fetch(protocol)
			fmt.Fprint(w, `<MediaContainer size="0"/>`)
		default:
			http.NotFound(w, r)
		}
	})
}

func TestPlex(t *testing.T) {
	t.Parallel()
	versionOnly := "[app.plex.cve-2026-96654:firm app.plex.cve-2026-96655:firm app.plex.cve-2026-96656:firm]"
	for _, tt := range []struct {
		version         string
		vulnerable, oob bool
		want            string
	}{
		{"1.43.2.10687-563d026ea", true, false, "[app.plex.cve-2026-96652:firm " + versionOnly[1:]},
		{"1.43.2.10687-563d026ea", true, true, "[app.plex.cve-2026-96652:certain " + versionOnly[1:]},
		{"1.43.2.10687-563d026ea", false, false, versionOnly}, // the version, without the probe's answer
		{"1.43.3.10861-07dfddaeb", false, false, "[]"},
	} {
		oobSrv := oobtest.New()
		srv := httptest.NewServer(plexSite(tt.version, tt.vulnerable, func(p string) {
			if strings.Contains(p, "://") {
				oobSrv.HitAll(p, "http", "192.0.2.60:40000")
			}
		}))
		settings := engine.Settings{}
		if tt.oob {
			settings = engine.Settings{OOB: oobSrv.Session(t), OOBWait: 200 * time.Millisecond}
		}
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, settings, Plex{})
		srv.Close()
		oobSrv.Close()
		var got []string
		for _, f := range rep.Findings {
			got = append(got, f.RuleID+":"+f.Confidence.String())
		}
		slices.Sort(got)
		if fmt.Sprint(got) != tt.want {
			t.Errorf("%s vulnerable %v oob %v: %v, want %s", tt.version, tt.vulnerable, tt.oob, got, tt.want)
		}
	}
}

// TestPlexOther: a site whose /identity isn't Plex's is left alone.
func TestPlexOther(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "<html>identity</html>")
	}))
	defer srv.Close()
	if rep := enginetest.Run(t, srv.URL+"/", engine.Safe, Plex{}); len(rep.Findings) != 0 {
		t.Errorf("not Plex: %v", rep.Findings)
	}
}
