package apps

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
)

// jbossSite is JBoss AS 6 with (invoker) or without its HTTP invoker;
// deserializing a URLDNS object looks its host up (lookup).
func jbossSite(invoker bool, lookup func(string)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "Servlet/3.0; JBossAS-6")
		body, _ := io.ReadAll(r.Body)
		if !invoker || r.Method != http.MethodPost {
			if r.URL.Path == "/" {
				fmt.Fprint(w, "<html>JBoss</html>")
				return
			}
			http.NotFound(w, r)
			return
		}
		if bytes.Contains(body, []byte("java.net.URL")) {
			lookup(string(body))
		}
		switch r.URL.Path {
		case "/invoker/readonly":
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, "java.lang.ClassCastException: java.lang.Integer cannot be cast to org.jboss.invocation.MarshalledInvocation")
		case "/invoker/JMXInvokerServlet":
			w.Header().Set("Content-Type", "application/x-java-serialized-object; class=org.jboss.invocation.MarshalledValue")
			fmt.Fprint(w, "\xac\xed\x00\x05sr\x00$org.jboss.invocation.MarshalledValue")
		default:
			http.NotFound(w, r)
		}
	})
}

func TestJBossInvoker(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		invoker, oob bool
		want         string
	}{
		{true, false, "[app.jboss.cve-2015-7501:firm app.jboss.cve-2017-12149:firm]"},
		{true, true, "[app.jboss.cve-2015-7501:certain app.jboss.cve-2017-12149:certain]"},
		{false, true, "[]"},
	} {
		oobSrv := oobtest.New()
		srv := httptest.NewServer(jbossSite(tt.invoker, func(s string) { oobSrv.HitAll(s, "dns", "192.0.2.50") }))
		settings := engine.Settings{}
		if tt.oob {
			settings = engine.Settings{OOB: oobSrv.Session(t), OOBWait: 300 * time.Millisecond}
		}
		rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, settings, recon.Root{}, JBossInvoker{})
		srv.Close()
		got := []string{}
		for _, f := range rep.Findings {
			got = append(got, f.RuleID+":"+f.Confidence.String())
		}
		sort.Strings(got)
		if fmt.Sprint(got) != tt.want {
			t.Errorf("invoker %v oob %v: %v, want %s", tt.invoker, tt.oob, got, tt.want)
		}
	}
}
