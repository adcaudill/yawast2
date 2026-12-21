package discovery

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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

// TestProductEndpointsWhen: a WordPress plugin's readme is asked for only
// where a page shows WordPress, and a recognized product's directories are
// recorded for http.static-traversal.
func TestProductEndpointsWhen(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, page string
		asked      bool
		want       []string
	}{
		{"wordpress", `<html><link href="/wp-content/themes/x/style.css"></html>`, true, []string{
			"catalog@Duplicator (WordPress plugin) GET /wp-admin/admin-ajax.php action ",
			"catalog@Duplicator (WordPress plugin) GET /wp-admin/admin-ajax.php file "}},
		{"not wordpress", `<html>hello</html>`, false, nil},
	} {
		var asked bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/wp-content/plugins/duplicator/readme.txt" {
				asked = true
				fmt.Fprint(w, "=== Duplicator - WordPress Migration Plugin ===")
				return
			}
			fmt.Fprint(w, tt.page)
		}))
		var got []string
		enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, ProductEndpoints{}, catalogPoints{got: &got})
		srv.Close()
		slices.Sort(got)
		if asked != tt.asked || !slices.Equal(got, tt.want) {
			t.Errorf("%s: asked %v, %q", tt.name, asked, got)
		}
	}
}

// productDirs records the catalog's directories.
type productDirs struct{ got *[]string }

func (productDirs) Meta() engine.Meta {
	return engine.Meta{ID: "test.product-dirs", Name: "product dirs", Description: "test fixture", Phase: engine.PhaseActive}
}

func (c productDirs) Run(_ context.Context, env *engine.Env) error {
	*c.got = engine.Slice(env.KB, facts.ProductDirs)
	return nil
}

// TestProductDirectories: Flink, recognized by its dashboard's title, has
// its log directory recorded.
func TestProductDirectories(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><head><title>Apache Flink Web Dashboard</title></head></html>`)
	}))
	defer srv.Close()
	var got []string
	enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, ProductEndpoints{}, productDirs{got: &got})
	if !slices.Equal(got, []string{"/jobmanager/logs"}) {
		t.Errorf("directories: %q", got)
	}
}

// catalogBodies records the catalog's points' request bodies.
type catalogBodies struct{ got *[]string }

func (catalogBodies) Meta() engine.Meta {
	return engine.Meta{ID: "test.catalog-bodies", Name: "catalog bodies", Description: "test fixture", Phase: engine.PhaseActive}
}

func (c catalogBodies) Run(ctx context.Context, env *engine.Env) error {
	for _, p := range engine.Slice(env.KB, facts.Points) {
		if !strings.HasPrefix(p.Source, "catalog@") {
			continue
		}
		req, err := p.Baseline(ctx)
		if err != nil {
			return err
		}
		b, _ := io.ReadAll(req.Body)
		*c.got = append(*c.got, p.Name+" "+string(b))
	}
	return nil
}

// TestProductEndpointsOrigin: GeoServer, whose root is a 404, is recognized
// by its probe (its WMS capabilities), and its demo requests' form names
// the site's own address ({origin}), as the endpoint takes only URLs on its
// own host; GetMap's SLD body is listed too.
func TestProductEndpointsOrigin(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/geoserver/wms" && r.URL.Query().Get("request") == "GetCapabilities" {
			fmt.Fprint(w, `<WMS_Capabilities><Service><Title>GeoServer Web Map Service</Title></Service></WMS_Capabilities>`)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	var got []string
	enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, ProductEndpoints{}, catalogBodies{got: &got})
	want := "url=" + url.QueryEscape(srv.URL) + "%2Fgeoserver%2Fows"
	if !slices.ContainsFunc(got, func(b string) bool { return strings.Contains(b, want) }) ||
		!slices.ContainsFunc(got, func(b string) bool { return strings.Contains(b, "<StyledLayerDescriptor") }) {
		t.Errorf("bodies: %q, want %s and an SLD", got, want)
	}
}
