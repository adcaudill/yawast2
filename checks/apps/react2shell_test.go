package apps

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// rscServer answers like a Next.js App Router site whose Flight decoder
// resolves "$1:..." paths in the given mode: "vulnerable" (inherited
// properties, reading from undefined fails), "skip" (the first fix: non-own
// properties are skipped), "reject" (every non-own reference fails, as in
// later React), or "pages" (a Pages Router site: no decoding at all).
func rscServer(mode string, hdr ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i+1 < len(hdr); i += 2 {
			w.Header().Set(hdr[i], hdr[i+1])
		}
		w.Header().Set("X-Powered-By", "Next.js")
		if r.Method != http.MethodPost || r.Header.Get("Next-Action") == "" || mode == "pages" {
			if mode != "pages" {
				w.Header().Set("Vary", "rsc, next-router-state-tree, next-router-prefetch")
			}
			fmt.Fprint(w, `<html><body><main>shop</main><script>self.__next_f.push([1,""])</script></body></html>`)
			return
		}
		_ = r.ParseMultipartForm(1 << 16) //nolint:gosec // a test server
		var root []string
		_ = json.Unmarshal([]byte(r.FormValue("0")), &root)
		fail := false
		for _, ref := range root {
			path := strings.Split(ref, ":")[1:]
			switch mode {
			case "reject":
				fail = fail || len(path) > 0
			case "vulnerable":
				// {}: only constructor (and what it leads to) is defined.
				v := "object"
				for _, k := range path {
					switch {
					case v == "undefined":
						fail = true
					case k == "constructor" && (v == "object" || v == "Object" || v == "Function"):
						v = map[string]string{"object": "Object", "Object": "Function", "Function": "Function"}[v]
					case k == "name" && (v == "Object" || v == "Function"):
						v = "string"
					case k == "length" && v == "string":
						v = "number"
					default:
						v = "undefined"
					}
				}
			}
		}
		if fail {
			w.Header().Set("Content-Type", "text/x-component")
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, "0:{\"a\":\"$@1\"}\n1:E{\"digest\":\"123\"}\n")
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, "Server action not found.")
	})
}

func TestReact2Shell(t *testing.T) {
	for _, c := range []struct {
		name, mode string
		hdr        []string
		want       bool
		note       string
	}{
		{"vulnerable", "vulnerable", nil, true, ""},
		{"first fix", "skip", nil, false, ""},
		{"later React rejects every reference", "reject", nil, false, "fail with any Flight reference"},
		{"pages router", "pages", nil, false, ""},
		{"on Vercel", "vulnerable", []string{"Server", "Vercel"}, false, "served by Vercel"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rep := run(t, rscServer(c.mode, c.hdr...), React2Shell{})
			got := false
			for _, f := range rep.Findings {
				if f.RuleID == ruleReact2Shell {
					got = true
					if len(f.Evidence.Related) != 3 || f.Location.Method != http.MethodPost {
						t.Errorf("evidence: %+v", f.Evidence)
					}
				}
			}
			if got != c.want {
				t.Errorf("finding = %v, want %v (%v)", got, c.want, enginetest.RuleIDs(rep))
			}
			if c.note != "" {
				found := false
				for _, ch := range rep.Checks {
					for _, n := range ch.Notes {
						found = found || strings.Contains(n, c.note)
					}
				}
				if !found {
					t.Errorf("no note containing %q", c.note)
				}
			}
		})
	}
}
