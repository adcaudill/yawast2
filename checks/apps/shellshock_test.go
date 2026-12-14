package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
)

var bashEcho = regexp.MustCompile(`echo yw\$\(\((\d+)\*(\d+)\)\)`)

// fakeBash answers as a CGI script under bash would: vulnerable to
// CVE-2014-6271 (prefix "() { :; };"), to CVE-2014-6278 only ("() { _; }
// >_[$($())] {"), or patched; a lookup in a header goes to the fake
// out-of-band server.
func fakeBash(mode string, oobSrv *oobtest.Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.7 (Ubuntu)")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><body><a href="/cgi-bin/status.cgi">Status</a></body></html>`)
			return
		case "/cgi-bin/status.cgi":
		default:
			http.NotFound(w, r)
			return
		}
		var out strings.Builder
		// Patched for CVE-2014-6271 only (bash 4.3 patch 26), bash refuses
		// that definition and then imports no other.
		if mode == "6278" {
			for _, vs := range r.Header {
				if strings.HasPrefix(vs[0], "() { :; };") {
					fmt.Fprint(w, "status: ok\n")
					return
				}
			}
		}
		for _, vs := range r.Header {
			v := vs[0]
			ran := (mode == "6271" && strings.HasPrefix(v, "() { :; };")) ||
				(mode != "patched" && strings.HasPrefix(v, "() { _; } >_[$($())] {"))
			if !ran {
				continue
			}
			if m := bashEcho.FindStringSubmatch(v); m != nil {
				a, _ := strconv.Atoi(m[1])
				b, _ := strconv.Atoi(m[2])
				fmt.Fprintf(&out, "\nyw%d\n", a*b)
			}
			if oobSrv != nil && strings.Contains(v, "nslookup") {
				oobSrv.HitAll(v, "dns", "192.0.2.60")
			}
		}
		w.Header().Set("Content-Type", "text/plain")
		// The script echoes the client's headers back, as many debugging
		// scripts do: the payload's text alone must prove nothing.
		fmt.Fprintf(w, "%sstatus: ok\nagent: %s\n", out.String(), r.UserAgent())
	})
}

func TestShellshock(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ mode, want string }{
		{"6271", "User-Agent CVE-2014-6271"},
		{"6278", "Referer CVE-2014-6278"},
		{"patched", ""},
	} {
		t.Run(c.mode, func(t *testing.T) {
			t.Parallel()
			rep := run(t, fakeBash(c.mode, nil), Shellshock{})
			var got []string
			for _, f := range rep.Findings {
				if f.RuleID == ruleShellshock {
					got = append(got, f.Location.Parameter+" "+f.Evidence.Data["cve"])
				}
			}
			if strings.Join(got, "|") != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// TestShellshockOOB: a script whose output doesn't show is found by its
// lookup (firm); one found in band reports nothing more out of band.
func TestShellshockOOB(t *testing.T) {
	t.Parallel()
	oobSrv := oobtest.New()
	defer oobSrv.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.7 (Ubuntu)")
		if r.URL.Path == "/cgi-bin/status.cgi" {
			for _, vs := range r.Header {
				if strings.HasPrefix(vs[0], "() { :; };") && strings.Contains(vs[0], "nslookup") {
					oobSrv.HitAll(vs[0], "dns", "192.0.2.61")
				}
			}
			fmt.Fprint(w, "status: ok")
			return
		}
		fmt.Fprint(w, `<html><body><a href="/cgi-bin/status.cgi">Status</a></body></html>`)
	}))
	defer srv.Close()
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{OOB: oobSrv.Session(t), OOBWait: 200 * time.Millisecond},
		recon.Root{}, discovery.Crawl{MaxPages: 20}, Shellshock{})
	fs := enginetest.Find(rep, ruleShellshock)
	if len(fs) != 1 || fs[0].Location.Parameter != "Accept-Language" || fs[0].Evidence.Data["technique"] != "out-of-band" {
		t.Errorf("%+v", fs)
	}

	oob2 := oobtest.New()
	defer oob2.Close()
	srv2 := httptest.NewServer(fakeBash("6271", oob2))
	defer srv2.Close()
	rep = enginetest.RunWith(t, srv2.URL+"/", engine.Safe, engine.Settings{OOB: oob2.Session(t), OOBWait: 200 * time.Millisecond},
		recon.Root{}, discovery.Crawl{MaxPages: 20}, Shellshock{})
	if fs := enginetest.Find(rep, ruleShellshock); len(fs) != 1 || fs[0].Evidence.Data["technique"] == "out-of-band" {
		t.Errorf("in band and out: %+v", fs)
	}
}
