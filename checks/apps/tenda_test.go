package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var tendaTestName = regexp.MustCompile(`^yw[a-z]+;sleep (\d+);$`)

// TestTenda: a drive's name that runs is reported; one that doesn't isn't,
// and another server isn't asked.
func TestTenda(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, title             string
		vulnerable, want, asked bool
	}{
		{"vulnerable", "Tenda WiFi", true, true, true},
		{"fixed", "Tenda WiFi", false, false, true},
		{"another", "Router", true, false, false},
	} {
		asked := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/":
				fmt.Fprintf(w, "<html><title>%s</title></html>", c.title)
			case "/goform/setUsbUnload/.js":
				asked = true
				if c.vulnerable {
					testSleep(tendaTestName, r.URL.Query().Get("deviceName"))
				}
				fmt.Fprint(w, `{"errCode":0}`)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{TimeDelay: time.Second}, recon.Root{}, Tenda{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleTendaUSB)) == 1; got != c.want || asked != c.asked {
			t.Errorf("%s: reported %v, asked %v", c.name, got, asked)
		}
	}
}
