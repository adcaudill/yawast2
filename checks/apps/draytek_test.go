package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

var (
	drayTekTestKey  = regexp.MustCompile(`^'\nexpr\$\{IFS\}(\d+)\$\{IFS\}-\$\{IFS\}(\d+)\n'$`)
	drayTekTestName = regexp.MustCompile(`^\.';expr (\d+) - (\d+);echo '1_$`)
)

// TestDrayTek: a sign-in and an upload that run the command in them are
// reported, the upload at intrusive only; ones that send it back aren't.
func TestDrayTek(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name          string
		level         engine.Intrusiveness
		vulnerable    bool
		login, upload bool
	}{
		{"intrusive", engine.Intrusive, true, true, true},
		{"safe", engine.Safe, true, true, false},
		{"fixed", engine.Intrusive, false, false, false},
	} {
		uploads := 0
		run := func(w http.ResponseWriter, re *regexp.Regexp, s string) {
			m := re.FindStringSubmatch(s)
			if !c.vulnerable || m == nil {
				fmt.Fprint(w, s)
				return
			}
			x, _ := strconv.Atoi(m[1])
			y, _ := strconv.Atoi(m[2])
			fmt.Fprintln(w, x-y)
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/":
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprint(w, "<html><title>Vigor Login Page</title></html>")
			case r.URL.Path == drayTekPage && r.PostFormValue("action") == "get_RSA_Key":
				fmt.Fprint(w, "Modulus=AC5EB369")
			case r.URL.Path == drayTekPage:
				run(w, drayTekTestKey, r.PostFormValue("keyPath"))
			case r.URL.Path == drayTekPage+"/cvmcfgupload":
				uploads++
				_, h, err := r.FormFile("abc")
				if err != nil || h.Header.Get("Content-Type") != "text/x-python-script" {
					t.Errorf("upload: %v", err)
					return
				}
				run(w, drayTekTestName, h.Filename)
			default:
				http.NotFound(w, r)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", c.level, recon.Root{}, DrayTek{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleDrayTekLogin)) == 1; got != c.login {
			t.Errorf("%s: sign-in reported %v", c.name, got)
		}
		if got := len(enginetest.Find(rep, ruleDrayTekUpload)) == 1; got != c.upload {
			t.Errorf("%s: upload reported %v", c.name, got)
		}
		if c.level == engine.Safe && uploads > 0 {
			t.Errorf("%s: %d uploads", c.name, uploads)
		}
	}
}
