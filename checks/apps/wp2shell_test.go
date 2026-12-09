package apps

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// wpSite simulates WordPress's REST API for the wp2shell probe: version
// shown in a generator tag ("" hides it), the Abilities namespace (6.9+),
// and a batch endpoint that misaligns (vulnerable) or not. batches counts
// the batch requests it got.
func wpSite(version string, abilities, vulnerable bool, batches *atomic.Int32) http.Handler {
	cond := regexp.MustCompile(`^0\) AND \((\d+)=(\d+)\) AND post_author NOT IN \(0$`)
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		gen := ""
		if version != "" {
			gen = `<meta name="generator" content="WordPress ` + version + `" />`
		}
		fmt.Fprint(w, `<html><head>`+gen+`<link rel="stylesheet" href="/wp-content/themes/t/style.css"></head></html>`)
	})
	mux.HandleFunc("/wp-json/{$}", func(w http.ResponseWriter, _ *http.Request) {
		ns := `"oembed/1.0","wp/v2"`
		if abilities {
			ns += `,"wp-abilities/v1"`
		}
		fmt.Fprint(w, `{"namespaces":[`+ns+`]}`)
	})
	mux.HandleFunc("POST /wp-json/batch/v1", func(w http.ResponseWriter, r *http.Request) {
		batches.Add(1)
		w.WriteHeader(http.StatusMultiStatus)
		if !vulnerable {
			fmt.Fprint(w, `{"responses":[{"status":400,"body":{"code":"parse_path_failed"}},{"status":401,"body":{"code":"rest_cannot_create"}},{"status":401,"body":{"code":"rest_cannot_create"}}]}`)
			return
		}
		var outer struct {
			Requests []struct {
				Path string `json:"path"`
				Body struct {
					Requests []struct {
						Path string `json:"path"`
					} `json:"requests"`
				} `json:"body"`
			} `json:"requests"`
		}
		_ = json.NewDecoder(r.Body).Decode(&outer)
		list := `[{"id":1}]`
		if u, err := url.Parse(outer.Requests[1].Body.Requests[1].Path); err == nil {
			if ex := u.Query().Get("author_exclude"); ex != "" {
				if m := cond.FindStringSubmatch(ex); m == nil || m[1] != m[2] {
					list = `[]`
				}
			}
		}
		fmt.Fprint(w, `{"responses":[{"status":400,"body":{}},{"status":207,"body":{"responses":[{"status":400,"body":{}},{"status":200,"body":`+
			list+`},{"status":200,"body":[{"id":1}]}]}},{"status":400,"body":{}}]}`)
	})
	return mux
}

func TestWP2Shell(t *testing.T) {
	for _, c := range []struct {
		name                  string
		version               string
		abilities, vulnerable bool
		want                  string // confidence, or "" for no finding
		probed                bool
	}{
		{"7.0.1", "7.0.1", true, true, "certain", true},
		{"7.0.1, version hidden", "", true, true, "certain", true},
		{"7.0.2: not probed (fixed)", "7.0.2", true, false, "", false},
		{"6.8.3: not probed (it would crash)", "6.8.3", false, false, "", false},
		{"hidden, no 6.9 namespace: not probed", "", false, false, "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var batches atomic.Int32
			rep := run(t, wpSite(c.version, c.abilities, c.vulnerable, &batches), WP2Shell{})
			fs := enginetest.Find(rep, ruleWP2Shell)
			got := ""
			if len(fs) == 1 {
				got = fs[0].Confidence.String()
			}
			if got != c.want || len(fs) > 1 {
				t.Errorf("findings %v, want %q", enginetest.RuleIDs(rep), c.want)
			}
			if (batches.Load() > 0) != c.probed {
				t.Errorf("%d batch requests, probed want %v", batches.Load(), c.probed)
			}
			if !c.probed && c.version == "" && !strings.Contains(fmt.Sprint(rep.Checks), "was not tested") {
				t.Errorf("no note: %+v", rep.Checks)
			}
			if !c.probed && c.version != "" && !strings.Contains(fmt.Sprint(rep.Checks), "not applicable: affects WordPress 6.9 - 6.9.4, 7.0 - 7.0.1, and the target's is "+c.version) {
				t.Errorf("not skipped as not applicable: %+v", rep.Checks)
			}
		})
	}
}
