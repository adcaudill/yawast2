package apps

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/checks/web"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

const (
	greetID  = "40ecdb75d12b6d4ab7ad24132cba5d986ec0f34d8e"
	silentID = "40aaaa75d12b6d4ab7ad24132cba5d986ec0f34d8e"
	secret   = "lab-only-not-a-secret" //nolint:gosec // a test app's stand-in, to show it isn't kept
)

// actionsApp answers like Next.js: greet echoes its argument; silent
// doesn't. Passed a reference to itself ($F1), greet stringifies its own
// source (vulnerable) or a placeholder (fixed).
func actionsApp(version string, vulnerable bool, refs *int) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch id := r.Header.Get("Next-Action"); {
		case r.URL.Path == "/chunk.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprintf(w, `window.next={version:"%s",appDir:!0};c=(0,n.createServerReference)("%s",n.callServer);d=(0,n.createServerReference)("%s",n.callServer);`,
				version, greetID, silentID)
		case id != "":
			w.Header().Set("Content-Type", "text/x-component")
			arg := ""
			if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
				*refs++
				if r.FormValue("0") == `["$F1"]` {
					arg = `async function c(a){const s="` + secret + `";return{message:` + "`Hello, ${a}!`" + `}}`
					if !vulnerable {
						arg = "function () { [omitted code] }"
					}
				}
			} else {
				b, _ := io.ReadAll(r.Body)
				arg = strings.Trim(string(b), `["]`)
			}
			fmt.Fprint(w, "0:{\"a\":\"$@1\",\"f\":\"\"}\n")
			if id == greetID {
				fmt.Fprintf(w, "1:{\"message\":\"Hello, %s!\"}\n", arg)
			} else {
				fmt.Fprint(w, "1:{\"ok\":true}\n")
			}
		default:
			w.Header().Set("Vary", "rsc, next-router-state-tree")
			fmt.Fprint(w, `<html><head><script src="/chunk.js"></script></head><body><script>self.__next_f.push([1,""])</script></body></html>`)
		}
	}))
}

func TestReactSource(t *testing.T) {
	for _, c := range []struct {
		name, version string
		vulnerable    bool
		level         engine.Intrusiveness
		want          string
	}{
		{"observed", "16.0.8", true, engine.Dangerous, "certain"},
		{"fixed, dangerous", "16.0.9", false, engine.Dangerous, ""},
		{"version only below dangerous", "16.0.8", true, engine.Safe, "tentative"},
		{"fixed version", "16.0.9", false, engine.Safe, ""},
		{"15.5 before the fix", "15.5.7", false, engine.Safe, "tentative"},
	} {
		var refs int
		srv := actionsApp(c.version, c.vulnerable, &refs)
		rep := enginetest.Run(t, srv.URL+"/", c.level, recon.Root{}, discovery.Crawl{MaxPages: 3}, web.JSLibraries{}, ReactSource{})
		f := enginetest.Find(rep, ruleReactSource)
		got := ""
		if len(f) == 1 {
			got = f[0].Confidence.String()
			if body := f[0].Evidence.Response; body != nil && strings.Contains(body.Body, secret) {
				t.Errorf("%s: the function's source was kept: %s", c.name, body.Body)
			}
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q (%v)", c.name, got, c.want, enginetest.RuleIDs(rep))
		}
		if c.level != engine.Dangerous && refs != 0 {
			t.Errorf("%s: %d Server Function calls below --level dangerous", c.name, refs)
		}
		if c.level == engine.Dangerous && refs != 1 {
			t.Errorf("%s: %d reference calls; only the one that echoes should get one", c.name, refs)
		}
		srv.Close()
	}
}
