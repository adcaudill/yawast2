package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// solrPKISite is Solr with authentication on; header is the PKI header a
// vulnerable server lets through with the :/admin/info/key suffix.
func solrPKISite(header string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/solr/admin/") {
			fmt.Fprint(w, "<html>Solr Admin</html>")
			return
		}
		if header != "" && r.Header.Get(header) != "" && strings.HasSuffix(r.URL.Path, "/admin/info/key") {
			fmt.Fprint(w, `{"responseHeader":{"status":0},"collections":["books"]}`)
			return
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="Solr"`)
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, "<title>Error 401 require authentication</title>")
	})
}

func TestSolrPKI(t *testing.T) {
	t.Parallel()
	for _, header := range []string{"SolrAuthV2", "SolrAuth", ""} {
		srv := httptest.NewServer(solrPKISite(header))
		rep := enginetest.Run(t, srv.URL+"/solr/", engine.Safe, recon.Root{}, SolrPKI{})
		srv.Close()
		got := len(rep.Findings) == 1 && rep.Findings[0].RuleID == ruleSolrPKI
		if got != (header != "") {
			t.Errorf("header %q: %v", header, rep.Findings)
		}
	}
}
