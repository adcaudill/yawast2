package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var unraidTestSum = regexp.MustCompile(`^<\?php echo "(yw[a-z]+)",(\d+)\+(\d+); \?>$`)

// TestUnraid: the console's page given around the sign-in is reported, and
// PHP it runs; one that shows the text as it is has only the first, and one
// that sends everything to the sign-in has neither.
func TestUnraid(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name         string
		open, runs   bool
		bypass, exec int
	}{
		{"vulnerable", true, true, 1, 1},
		{"no PHP", true, false, 1, 0},
		{"fixed", false, false, 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				switch {
				case r.URL.Path == "/login":
					fmt.Fprint(w, `<html><title>Tower/Login</title><style>src: url('/webGui/styles/clear-sans.woff')</style></html>`)
				case c.open && strings.HasPrefix(r.URL.Path, unraidOpen):
					text := r.URL.Query().Get("site[x][text]")
					if m := unraidTestSum.FindStringSubmatch(text); m != nil && c.runs {
						x, _ := strconv.Atoi(m[2])
						y, _ := strconv.Atoi(m[3])
						text = m[1] + strconv.Itoa(x+y)
					}
					fmt.Fprintf(w, "<html><title>Tower/</title>\n Version: 6.8.0&nbsp;<div>%s</div></html>", text)
				default:
					http.Redirect(w, r, "/login", http.StatusFound)
				}
			}))
			defer srv.Close()
			rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Unraid{})
			if got := len(enginetest.Find(rep, ruleUnraidBypass)); got != c.bypass {
				t.Errorf("bypass: %d findings, want %d", got, c.bypass)
			}
			if got := len(enginetest.Find(rep, ruleUnraidExec)); got != c.exec {
				t.Errorf("PHP: %d findings, want %d", got, c.exec)
			}
		})
	}
}
