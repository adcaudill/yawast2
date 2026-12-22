package apps

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var (
	netgearTestSum = regexp.MustCompile(`(yw[a-z]+)\$\(\((\d+)\+(\d+)\)\)\\\\n$`)
	netgearTestMAC = regexp.MustCompile(`^;sleep (\d+);false #[0-9A-F]{12}$`)
)

// TestNetgearCGI: a shell's sum after /cgi-bin/; is reported; the path
// sent back as it came isn't.
func TestNetgearCGI(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasPrefix(r.RequestURI, "/cgi-bin/;") {
				w.Header().Set("WWW-Authenticate", `Basic realm="NETGEAR R7000"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			m := netgearTestSum.FindStringSubmatch(r.RequestURI)
			if !vulnerable || m == nil || strings.Contains(strings.TrimPrefix(r.RequestURI, "/cgi-bin/"), "/") {
				fmt.Fprint(w, r.RequestURI)
				return
			}
			x, _ := strconv.Atoi(m[2])
			y, _ := strconv.Atoi(m[3])
			fmt.Fprint(w, m[1]+strconv.Itoa(x+y))
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Netgear{})
		srv.Close()
		got := enginetest.Find(rep, ruleNetgearCGI)
		if (len(got) == 1) != vulnerable {
			t.Errorf("vulnerable %v: %d findings", vulnerable, len(got))
		}
		if vulnerable && len(got) == 1 && got[0].Evidence.Data["model"] != "NETGEAR R7000" {
			t.Errorf("data: %v", got[0].Evidence.Data)
		}
	}
}

// TestNetgearBoard: the factory page that runs its macAddress is reported;
// one behind the sign-in isn't asked.
func TestNetgearBoard(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		posted := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/":
				fmt.Fprint(w, "<html><title>Netgear</title></html>")
			case r.URL.Path == "/boardDataWW.php" && !vulnerable:
				posted = posted || r.Method == http.MethodPost
				http.Redirect(w, r, "/index.php", http.StatusFound)
			case r.URL.Path == "/boardDataWW.php":
				if r.Method == http.MethodPost {
					testSleep(netgearTestMAC, r.PostFormValue("macAddress"))
				}
				fmt.Fprint(w, `<html><form method="post"><input name="macAddress"></form></html>`)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{TimeDelay: time.Second}, recon.Root{}, Netgear{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleNetgearBoard)) == 1; got != vulnerable || posted {
			t.Errorf("vulnerable %v: reported %v, posted %v", vulnerable, got, posted)
		}
	}
}

var netgearTestDiag = regexp.MustCompile(`;sleep (\d+);$`)

// TestNetgearDiagnostics: signed in, a DGN2200 that runs the address and
// the name is reported for each; one that doesn't isn't, and signed out it
// isn't asked.
func TestNetgearDiagnostics(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name               string
		vulnerable, signed bool
	}{{"vulnerable", true, true}, {"fixed", false, true}, {"signed out", true, false}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			posted := false
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !c.signed {
					w.Header().Set("WWW-Authenticate", `Basic realm="NETGEAR DGN2200"`)
					w.WriteHeader(http.StatusUnauthorized)
				}
				param := map[string]string{"/ping.cgi": "ping_IPAddr", "/dnslookup.cgi": "host_name"}[r.URL.Path]
				if param != "" && r.Method == http.MethodPost {
					posted = true
					if c.vulnerable {
						testSleep(netgearTestDiag, r.PostFormValue(param))
					}
				}
				fmt.Fprint(w, `<html><head><META name="description" content="`+map[bool]string{true: "DGN2200"}[c.signed]+`"></head></html>`)
			}))
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{TimeDelay: time.Second}, recon.Root{}, Netgear{})
			srv.Close()
			want := map[bool]int{true: 1}[c.vulnerable && c.signed]
			if p, d := len(enginetest.Find(rep, ruleNetgearPing)), len(enginetest.Find(rep, ruleNetgearDNS)); p != want || d != want {
				t.Errorf("ping %d, lookup %d, want %d", p, d, want)
			}
			if posted != c.signed {
				t.Errorf("posted %v", posted)
			}
		})
	}
}

// TestNetgearPassword: a recovery page that shows the password for the
// number of the last refusal is reported, without the password; one that
// asks the questions isn't.
func TestNetgearPassword(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		var id atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/passwordrecovered.cgi" && r.Method == http.MethodPost && vulnerable &&
				r.URL.Query().Get("id") == strconv.FormatInt(id.Load(), 10) {
				fmt.Fprint(w, "<tr><td align=\"right\">Router Admin Password</td>\n<td align=\"left\">hunter2-lab</td></tr>")
				return
			}
			w.Header().Set("WWW-Authenticate", `Basic realm="NETGEAR "`)
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprintf(w, `<form method="post" action="unauth.cgi?id=%d" name="aForm"></form>`, id.Add(1))
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, Netgear{})
		srv.Close()
		got := enginetest.Find(rep, ruleNetgearAdmin)
		if (len(got) == 1) != vulnerable {
			t.Fatalf("vulnerable %v: %d findings", vulnerable, len(got))
		}
		if b, _ := json.Marshal(got); strings.Contains(string(b), "hunter2-lab") {
			t.Error("the password is in the report")
		}
	}
}
