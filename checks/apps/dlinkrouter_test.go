package apps

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var (
	dlinkTestHNAP = regexp.MustCompile("^\"http://purenetworks\\.com/HNAP1/GetDeviceSettings/`sleep (\\d+)`\"$")
	dlinkTestSOAP = regexp.MustCompile(`^service=WANIPConn1;sleep\$\{IFS\}(\d+);$`)
)

// testSleep sleeps for the seconds re finds in s.
func testSleep(re *regexp.Regexp, s string) {
	if m := re.FindStringSubmatch(s); m != nil {
		secs, _ := strconv.Atoi(m[1])
		time.Sleep(time.Duration(secs) * time.Second)
	}
}

// TestDLinkRouter: HNAP that runs its SOAPAction and soap.cgi that runs its
// service are reported; the fixed HNAP (which asks for a sign-in), and a
// server that isn't D-Link's, aren't.
func TestDLinkRouter(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, server         string
		hnap, soap           bool
		wantHNAP, wantSOAP   bool
		soapAsked, hnapAsked bool
	}{
		{"both", "Linux, HTTP/1.1, DIR-868L Ver 1.12", true, true, true, true, true, true},
		{"fixed", "Linux, HTTP/1.1, DIR-645 Ver 1.05", false, false, false, false, true, true},
		{"another server", "nginx", false, true, false, false, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var soapAsked, hnapAsked bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Server", c.server)
				switch {
				case r.URL.Path == "/":
					fmt.Fprint(w, "<html><title>Home</title></html>")
				case r.URL.Path == "/HNAP1/" && r.Method == http.MethodGet:
					fmt.Fprint(w, `<GetDeviceSettingsResponse xmlns="http://purenetworks.com/HNAP1/"><VendorName>D-Link</VendorName><ModelName>DIR-645</ModelName></GetDeviceSettingsResponse>`)
				case r.URL.Path == "/HNAP1/":
					hnapAsked = true
					if !c.hnap {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					testSleep(dlinkTestHNAP, r.Header.Get("SOAPAction"))
					w.WriteHeader(http.StatusInternalServerError)
				case strings.HasPrefix(r.RequestURI, "/soap.cgi?"):
					soapAsked = true
					if c.soap {
						testSleep(dlinkTestSOAP, strings.TrimPrefix(r.RequestURI, "/soap.cgi?"))
					}
					_, _ = io.Copy(io.Discard, r.Body)
					w.WriteHeader(http.StatusInternalServerError)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{TimeDelay: time.Second}, recon.Root{}, DLinkRouter{})
			if got := len(enginetest.Find(rep, ruleDLinkHNAP)) == 1; got != c.wantHNAP {
				t.Errorf("HNAP reported %v", got)
			}
			if got := len(enginetest.Find(rep, ruleDLinkSOAP)) == 1; got != c.wantSOAP {
				t.Errorf("soap.cgi reported %v", got)
			}
			if soapAsked != c.soapAsked || hnapAsked != c.hnapAsked {
				t.Errorf("asked: soap.cgi %v, HNAP %v", soapAsked, hnapAsked)
			}
		})
	}
}
