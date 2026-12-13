package sqli_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/inject/sqli"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
)

// TestOutOfBand: a blind injection on Oracle (the same page whatever the
// value, no errors, no delay) is found by the name lookup UTL_INADDR makes;
// a POST never gets SQL Server's stacked xp_dirtree; without --oob, nothing
// is sent out of band.
func TestOutOfBand(t *testing.T) {
	t.Parallel()
	oobSrv := oobtest.New()
	defer oobSrv.Close()
	lookup := regexp.MustCompile(`UTL_INADDR\.GET_HOST_ADDRESS\('([^']+)'\)`)
	var mu sync.Mutex
	var posted []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("q")
		if r.Method == http.MethodPost {
			v = r.PostFormValue("name")
			mu.Lock()
			posted = append(posted, v)
			mu.Unlock()
		}
		// WHERE name = '<v>': Oracle runs the lookup where the quote
		// before it closes the string.
		if m := lookup.FindStringSubmatch(v); m != nil && strings.HasPrefix(v, "alpha'||") && r.URL.Path == "/report" {
			oobSrv.HitAll(m[1], "dns", "192.0.2.40")
		}
		fmt.Fprint(w, "<p>Thanks.</p>")
	}))
	defer srv.Close()
	seed := enginetest.Seed{Points: []inject.Point{
		point(t, srv.URL, "GET", "/report", "q", "alpha"),
		point(t, srv.URL, "GET", "/safe", "q", "alpha"),
		point(t, srv.URL, "POST", "/save", "name", "alpha"),
	}}
	settings := engine.Settings{OOB: oobSrv.Session(t), OOBWait: 300 * time.Millisecond, TimeDelay: time.Second}
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, settings, seed, sqli.Check{})
	fs := enginetest.Find(rep, "inject.sqli")
	if len(fs) != 1 || !strings.HasSuffix(fs[0].Location.URL, "/report") || fs[0].Evidence.Data["technique"] != "out-of-band" ||
		fs[0].Evidence.Data["dbms"] != "Oracle" {
		t.Fatalf("findings: %+v", fs)
	}
	for _, v := range posted {
		if strings.Contains(v, "xp_dirtree") {
			t.Errorf("a stacked statement in a POST: %q", v)
		}
	}
	if !slicesContain(posted, "fn_xe_file_target_read_file") {
		t.Error("the POST got no out-of-band payload")
	}

	// Without a session: no payload names a host.
	mu.Lock()
	posted = nil
	mu.Unlock()
	enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{TimeDelay: time.Second}, seed, sqli.Check{})
	if slicesContain(posted, "UTL_INADDR") || slicesContain(posted, "fn_xe") {
		t.Error("out-of-band payloads without a session")
	}
}

func slicesContain(vs []string, sub string) bool {
	for _, v := range vs {
		if strings.Contains(v, sub) {
			return true
		}
	}
	return false
}
