package apps

import (
	"fmt"
	"io"
	"net"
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
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{TimeDelay: time.Second}, recon.Root{}, DLinkRouter{UPnPPort: testPort(srv)})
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

var dlinkTestGENA = regexp.MustCompile("^service=`sleep\\$\\{IFS\\}(\\d+)`$")

// testPort is a test server's port.
func testPort(srv *httptest.Server) string {
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	return port
}

// TestDLinkRouterGENA: a UPnP subscription that runs its service, on the
// UPnP server's own port, is reported.
func TestDLinkRouterGENA(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "Linux, UPnP/1.0, DIR-859 Ver 1.05")
			if r.Method != "SUBSCRIBE" || !strings.HasPrefix(r.RequestURI, "/gena.cgi?") || r.Header.Get("Timeout") != "Second-1" {
				http.NotFound(w, r)
				return
			}
			if vulnerable {
				testSleep(dlinkTestGENA, strings.TrimPrefix(r.RequestURI, "/gena.cgi?"))
			}
		}))
		web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Server", "Linux, HTTP/1.1, DIR-859 Ver 1.05")
			w.WriteHeader(http.StatusForbidden)
		}))
		rep := enginetest.RunWith(t, web.URL+"/", engine.Safe, engine.Settings{TimeDelay: time.Second}, recon.Root{}, DLinkRouter{UPnPPort: testPort(srv)})
		srv.Close()
		web.Close()
		if got := len(enginetest.Find(rep, ruleDLinkGENA)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}

// TestDLinkRouterSettings: getcfg.php that takes its user's group from the
// request, and hedwig.cgi that loads any file, are reported; those that
// refuse, and a getcfg.php that answers anyone, aren't.
func TestDLinkRouterSettings(t *testing.T) {
	t.Parallel()
	const refused, clock = "<postxml><message>Not authorized</message></postxml>", "<module><time><timezone>61</timezone></time></module>"
	for _, c := range []struct {
		name                    string
		plain, injected, loaded string
		getcfg, hedwig          bool
	}{
		{"vulnerable", refused, clock, clock, true, true},
		{"fixed", refused, refused, "<hedwig><result>FAILED</result></hedwig>", false, false},
		{"public", clock, clock, "", false, false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			switch {
			case r.URL.Path == "/":
				fmt.Fprint(w, "<html><title>D-LINK SYSTEMS, INC. | WIRELESS ROUTER</title></html>")
			case r.URL.Path == "/getcfg.php" && string(body) == "SERVICES=DEVICE.TIME%0aAUTHORIZED_GROUP=1":
				fmt.Fprint(w, c.injected)
			case r.URL.Path == "/getcfg.php":
				fmt.Fprint(w, c.plain)
			case r.URL.Path == "/hedwig.cgi" && strings.Contains(string(body), "/getcfg/DEVICE.TIME.xml<") && r.Header.Get("Cookie") != "":
				fmt.Fprint(w, c.loaded)
			case r.URL.Path == "/hedwig.cgi":
				fmt.Fprint(w, "<hedwig><message>No implementation</message></hedwig>")
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, DLinkRouter{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleDLinkGetcfg)) == 1; got != c.getcfg {
			t.Errorf("%s: getcfg.php reported %v", c.name, got)
		}
		if got := len(enginetest.Find(rep, ruleDLinkHedwig)) == 1; got != c.hedwig {
			t.Errorf("%s: hedwig.cgi reported %v", c.name, got)
		}
	}
}

var dlinkTestPing = regexp.MustCompile(`^127\.0\.0\.1 >/dev/null\n\[ \$\(\((\d+)\+(\d+)\)\) = (\d+) \]&&ping -c 1 127\.0\.0\.1$`)

// TestDLinkRouterPing: a ping test whose address a shell reads is reported;
// one that always answers the same isn't.
func TestDLinkRouterPing(t *testing.T) {
	t.Parallel()
	for name, answer := range map[string]func(m []string) bool{
		"vulnerable": func(m []string) bool {
			x, _ := strconv.Atoi(m[1])
			y, _ := strconv.Atoi(m[2])
			return m[3] == strconv.Itoa(x+y)
		},
		"alive":  func([]string) bool { return true },
		"silent": func([]string) bool { return false },
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/":
				fmt.Fprint(w, "<html><title>D-LINK CORPORATION, INC | WIRELESS ROUTER | LOGIN</title></html>")
			case "/apply_sec.cgi":
				m := dlinkTestPing.FindStringSubmatch(r.PostFormValue("ping_ipaddr"))
				if m == nil || r.PostFormValue("action") != "ping_test" {
					t.Errorf("address %q", r.PostFormValue("ping_ipaddr"))
					return
				}
				if answer(m) {
					fmt.Fprint(w, "ping: 127.0.0.1 is alive")
				} else {
					fmt.Fprint(w, "ping: 127.0.0.1 No response from host")
				}
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, DLinkRouter{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleDLinkPing)) == 1; got != (name == "vulnerable") {
			t.Errorf("%s: reported %v", name, got)
		}
	}
}
