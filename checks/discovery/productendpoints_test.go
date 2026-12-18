package discovery

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
)

// catalogPoints records the catalog's injection points.
type catalogPoints struct{ got *[]string }

func (catalogPoints) Meta() engine.Meta {
	return engine.Meta{ID: "test.catalog-points", Name: "catalog points", Description: "test fixture", Phase: engine.PhaseActive}
}

func (c catalogPoints) Run(_ context.Context, env *engine.Env) error {
	for _, p := range engine.Slice(env.KB, facts.Points) {
		if strings.HasPrefix(p.Source, "catalog@") {
			*c.got = append(*c.got, fmt.Sprintf("%s %s %s %s %s", p.Source, p.Method, p.URL.Path, p.Name, p.Header.Get("Referer")))
		}
	}
	return nil
}

// TestProductEndpoints: a page showing Zabbix makes its RPC script's
// inputs points, unless the script is answered 404; Webmin, recognized by
// its Server header, gets its password form, with the headers it wants;
// a site showing neither gets nothing.
func TestProductEndpoints(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		page string
		hdr  string
		rpc  bool
		want []string
	}{
		{"zabbix", `<html><footer>&copy; Zabbix SIA</footer></html>`, "", true, []string{
			"catalog@Zabbix GET /jsrpc.php method ", "catalog@Zabbix GET /jsrpc.php mode ",
			"catalog@Zabbix GET /jsrpc.php profileIdx ", "catalog@Zabbix GET /jsrpc.php profileIdx2 ",
			"catalog@Zabbix GET /jsrpc.php resourcetype ", "catalog@Zabbix GET /jsrpc.php type "}},
		{"zabbix, no rpc", `<html>Zabbix SIA</html>`, "", false, nil},
		{"webmin", `<html>login</html>`, "MiniServ/1.910", false, nil},
		{"neither", `<html>hello</html>`, "", true, nil},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if tt.hdr != "" {
				w.Header().Set("Server", tt.hdr)
			}
			if r.URL.Path == "/jsrpc.php" && !tt.rpc {
				http.NotFound(w, r)
				return
			}
			fmt.Fprint(w, tt.page)
		}))
		var got []string
		enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, ProductEndpoints{}, catalogPoints{got: &got})
		origin := srv.URL
		srv.Close()
		slices.Sort(got)
		want := tt.want
		if tt.name == "webmin" {
			for _, f := range []string{"expired", "new1", "new2", "old", "pam", "user"} {
				want = append(want, "catalog@Webmin POST /password_change.cgi "+f+" "+origin+"/session_login.cgi")
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q\nwant %q", tt.name, got, want)
		}
	}
}
