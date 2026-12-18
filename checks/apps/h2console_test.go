package apps

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
)

var h2Init = regexp.MustCompile(`INIT=CALL CAST\('(yawast[0-9a-f]+)'\|\|\((\d+)\*(\d+)\) AS INT\)`)

// h2Site is the H2 console at /h2-console/: memOpen runs a plain URL's
// INIT, bypass runs one past FORBID_CREATION, jndi looks up the URL.
func h2Site(memOpen, bypass, jndi bool, lookup func(string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/h2-console/":
			fmt.Fprint(w, `<title>H2 Console</title><frame src="login.jsp?jsessionid=0a1b2c">`)
		case "/h2-console/login.do":
			b, _ := io.ReadAll(r.Body)
			f, _ := url.ParseQuery(string(b))
			u, driver := f.Get("url"), f.Get("driver")
			if driver == "javax.naming.InitialContext" {
				if jndi {
					lookup(u)
				}
				fmt.Fprint(w, "javax.naming.CommunicationException [90000-204]")
				return
			}
			m := h2Init.FindStringSubmatch(u)
			bypassed := strings.Contains(u, "FORBID_CREATION=FALSE") && strings.HasSuffix(u, `\`)
			if m != nil && ((memOpen && !bypassed) || (bypass && bypassed)) {
				a, _ := strconv.Atoi(m[2])
				c, _ := strconv.Atoi(m[3])
				fmt.Fprintf(w, `Data conversion error converting "%s%d"; [22018-204]`, m[1], a*c)
				return
			}
			fmt.Fprint(w, `Database "mem:x" not found [90149-210]`)
		default:
			fmt.Fprint(w, "<html>app</html>")
		}
	})
}

func TestH2Console(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		mem, bypass, jndi, oob bool
		want                   string
	}{
		{true, false, true, false, "[app.h2.cve-2018-10054]"},
		{false, true, true, true, "[app.h2.cve-2021-42392 app.h2.cve-2022-23221]"},
		{false, true, false, true, "[app.h2.cve-2022-23221]"},
		{false, false, false, true, "[]"},
	} {
		oobSrv := oobtest.New()
		srv := httptest.NewServer(h2Site(tt.mem, tt.bypass, tt.jndi, func(s string) { oobSrv.HitAll(s, "ldap", "192.0.2.50") }))
		settings := engine.Settings{}
		if tt.oob {
			settings = engine.Settings{OOB: oobSrv.Session(t), OOBWait: 300 * time.Millisecond}
		}
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, settings, recon.Root{}, H2Console{})
		srv.Close()
		got := []string{}
		for _, f := range rep.Findings {
			got = append(got, f.RuleID)
		}
		sort.Strings(got)
		if fmt.Sprint(got) != tt.want {
			t.Errorf("%+v: %v", tt, got)
		}
	}
}
