package apps

import (
	"encoding/base64"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// TestDLinkNAS: messagebus let in without a password, and its command run,
// are each reported; a page that lets anyone in, or nobody, isn't.
func TestDLinkNAS(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name       string
		users      string // who is let in: "" nobody, "*" anyone
		runs       bool
		user, exec bool
	}{
		{"vulnerable", "messagebus", true, true, true},
		{"account only", "messagebus", false, true, false},
		{"fixed", "", false, false, false},
		{"anyone", "*", false, false, false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			switch r.URL.Path {
			case "/":
				fmt.Fprint(w, `<html><script src="/web/function/rc4.js"></script></html>`)
			case dlinkNASPage:
				if c.users != "*" && q.Get("user") != c.users {
					fmt.Fprint(w, "<config><nas_sharing><auth_state>0</auth_state></nas_sharing></config>")
					return
				}
				command, _ := base64.StdEncoding.DecodeString(q.Get("system"))
				if words := strings.Split(string(command), "\t"); c.runs && len(words) == 4 && words[0] == "expr" && words[2] == "+" {
					x, _ := strconv.Atoi(words[1])
					y, _ := strconv.Atoi(words[3])
					fmt.Fprintln(w, x+y)
				}
				fmt.Fprint(w, "<config><nas_sharing><auth_state>1</auth_state></nas_sharing></config>")
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, DLinkNAS{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleDLinkNASUser)) == 1; got != c.user {
			t.Errorf("%s: account reported %v", c.name, got)
		}
		if got := len(enginetest.Find(rep, ruleDLinkNASExec)) == 1; got != c.exec {
			t.Errorf("%s: command reported %v", c.name, got)
		}
	}
}

var dlinkTestTime = regexp.MustCompile(`^\$\{yw\?\$\(\[ \$\(\((\d+)\+(\d+)\)\) = (\d+) \]&&echo>/tmp/sntp_ok\)\}$`)

// TestDLinkNASTime: time settings that answer without a session are
// reported, for certain once the server runs in a shell, and put back.
func TestDLinkNASTime(t *testing.T) {
	t.Parallel()
	const was = "time.example & co"
	for _, c := range []struct {
		name       string
		open, runs bool
		level      engine.Intrusiveness
		want       finding.Confidence
	}{
		{"safe", true, true, engine.Safe, finding.ConfidenceTentative},
		{"intrusive", true, true, engine.Intrusive, finding.ConfidenceCertain},
		{"open, no shell", true, false, engine.Intrusive, finding.ConfidenceTentative},
		{"fixed", false, false, engine.Intrusive, finding.Confidence(-1)},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var mu sync.Mutex
			server := was
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/":
					fmt.Fprint(w, `<html><script src="/web/function/rc4.js"></script></html>`)
				case r.URL.Path != dlinkNASSystem || !c.open:
					http.NotFound(w, r)
				case r.FormValue("cmd") == "cgi_get_time":
					mu.Lock()
					defer mu.Unlock()
					fmt.Fprintf(w, "<time>\n<ntp_enable>1</ntp_enable>\n<ntp_server>%s</ntp_server>\n</time>", html.EscapeString(server))
				case r.FormValue("cmd") == "cgi_ntp_time":
					mu.Lock()
					server = r.FormValue("f_ntp_server")
					mu.Unlock()
					if m := dlinkTestTime.FindStringSubmatch(r.FormValue("f_ntp_server")); m != nil {
						x, _ := strconv.Atoi(m[1])
						y, _ := strconv.Atoi(m[2])
						if !c.runs || m[3] != strconv.Itoa(x+y) {
							time.Sleep(5100 * time.Millisecond)
						}
					}
				}
			}))
			defer srv.Close()
			rep := enginetest.Run(t, srv.URL+"/", c.level, recon.Root{}, DLinkNAS{})
			found := enginetest.Find(rep, ruleDLinkNASTime)
			if !c.open {
				if len(found) != 0 {
					t.Error("reported")
				}
				return
			}
			if len(found) != 1 || found[0].Confidence != c.want {
				t.Errorf("found %+v", found)
			}
			if server != was {
				t.Errorf("the setting was left as %q", server)
			}
		})
	}
}
