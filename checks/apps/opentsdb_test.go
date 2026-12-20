package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// openTSDBTestSleep is the delay a graph parameter asks for.
var openTSDBTestSleep = regexp.MustCompile(`sleep (\d+)`)

// openTSDBSite is OpenTSDB; yrange and key say which parameter reaches the
// shell, metrics whether a metric exists; put counts stored points.
func openTSDBSite(yrange, key, metrics bool, put *atomic.Int32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/version":
			fmt.Fprint(w, `{"version":"2.4.0","repo_status":"MINT","short_revision":"14ab3ef"}`)
		case "/api/suggest":
			if metrics {
				fmt.Fprint(w, `["sys.cpu.nice"]`)
				return
			}
			fmt.Fprint(w, `[]`)
		case "/api/put":
			put.Add(1)
			w.WriteHeader(http.StatusNoContent)
		case "/api/query":
			fmt.Fprint(w, `[{"metric":"m","dps":{"1700000000":1}}]`)
		case "/q":
			q := r.URL.Query()
			for _, p := range []struct {
				on    bool
				value string
			}{{yrange, q.Get("yrange")}, {key, q.Get("key")}} {
				if m := openTSDBTestSleep.FindStringSubmatch(p.value); p.on && m != nil {
					secs, _ := strconv.Atoi(m[1])
					time.Sleep(time.Duration(secs) * time.Second)
				}
			}
			http.Error(w, "gnuplot error", http.StatusBadRequest)
		default:
			http.NotFound(w, r)
		}
	})
}

// TestOpenTSDB: each parameter whose sleep delays the graph is reported
// under its CVE; a metric is stored only at intrusive, and only when none
// exists.
func TestOpenTSDB(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name                 string
		yrange, key, metrics bool
		level                engine.Intrusiveness
		want                 []string
		puts                 int32
	}{
		{"2.4.0", true, true, true, engine.Safe, []string{ruleOpenTSDBYRange, ruleOpenTSDBKey}, 0},
		{"2.4.1", false, true, true, engine.Safe, []string{ruleOpenTSDBKey}, 0},
		{"fixed", false, false, true, engine.Safe, nil, 0},
		{"no metric, safe", true, true, false, engine.Safe, nil, 0},
		{"no metric, intrusive", false, true, false, engine.Intrusive, []string{ruleOpenTSDBKey}, 1},
	} {
		var put atomic.Int32
		srv := httptest.NewServer(openTSDBSite(tt.yrange, tt.key, tt.metrics, &put))
		rep := enginetest.RunWith(t, srv.URL+"/", tt.level, engine.Settings{TimeDelay: time.Second}, OpenTSDB{})
		srv.Close()
		var got []string
		for _, f := range rep.Findings {
			got = append(got, f.RuleID)
		}
		if fmt.Sprint(got) != fmt.Sprint(tt.want) || put.Load() != tt.puts {
			t.Errorf("%s: %v (%d points stored), want %v (%d)", tt.name, got, put.Load(), tt.want, tt.puts)
		}
	}
}
