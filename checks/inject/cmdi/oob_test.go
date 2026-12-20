package cmdi_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/inject/cmdi"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// TestOOBCommandInjection: a blind injection (no output, no delay) is found
// by the lookup the injected command makes, naming its separator; a value
// the server only quotes into an argument isn't.
func TestOOBCommandInjection(t *testing.T) {
	oobSrv := oobtest.New()
	defer oobSrv.Close()
	// "nslookup " + host run by a shell: a separator then nslookup runs it.
	injected := regexp.MustCompile(`^example\.com\|nslookup (\S+)`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("host")
		if r.URL.Path == "/ping" {
			if m := injected.FindStringSubmatch(v); m != nil {
				oobSrv.HitAll(m[1], "dns", "192.0.2.9")
			}
		}
		fmt.Fprint(w, "<p>Done.</p>")
	}))
	defer srv.Close()
	seed := enginetest.Seed{Points: []inject.Point{
		point(t, srv.URL, "GET", "/ping", "host", "example.com"),
		point(t, srv.URL, "GET", "/quoted", "host", "example.com"),
	}}
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe,
		engine.Settings{OOB: oobSrv.Session(t), OOBWait: 200 * time.Millisecond}, seed, cmdi.Check{})
	fs := enginetest.Find(rep, "inject.cmdi")
	if len(fs) != 1 || !strings.HasSuffix(fs[0].Location.URL, "/ping") || fs[0].Location.Parameter != "host" ||
		fs[0].Confidence != finding.ConfidenceFirm || fs[0].Evidence.Data["separator"] != "pipe" ||
		!strings.Contains(fs[0].Evidence.Payload, "nslookup "+fs[0].Evidence.Data["oob_host"]) {
		t.Fatalf("findings: %+v", fs)
	}
}

// TestOOBProxyCommand: a host name handed to rsh or ssh (PHP's imap_open,
// CVE-2018-19518) runs the command its -oProxyCommand option names; the
// lookup, sent with tabs for spaces, is found and names the form.
func TestOOBProxyCommand(t *testing.T) {
	oobSrv := oobtest.New()
	defer oobSrv.Close()
	proxy := regexp.MustCompile(`^x -oProxyCommand=getent\thosts\t(\S+)\t`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if m := proxy.FindStringSubmatch(r.URL.Query().Get("hostname")); m != nil {
			oobSrv.HitAll(m[1], "dns", "192.0.2.10")
		}
		fmt.Fprint(w, "<p>Connect failed!</p>")
	}))
	defer srv.Close()
	seed := enginetest.Seed{Points: []inject.Point{point(t, srv.URL, "GET", "/imap", "hostname", "mail.example.com")}}
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe,
		engine.Settings{OOB: oobSrv.Session(t), OOBWait: 200 * time.Millisecond}, seed, cmdi.Check{})
	fs := enginetest.Find(rep, "inject.cmdi")
	if len(fs) != 1 || fs[0].Evidence.Data["separator"] != "ssh-proxycommand" {
		t.Fatalf("findings: %+v", fs)
	}
}
