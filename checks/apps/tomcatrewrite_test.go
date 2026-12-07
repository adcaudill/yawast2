package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// fakeRewrite simulates RewriteCond %{QUERY_STRING} ^file=(.*)$ and
// RewriteRule ^/download$ /files/%1: the raw parameter is put into the
// path, path parameters are dropped, and the path is normalized then
// decoded (vulnerable) or decoded then normalized (fixed). A path starting
// with /WEB-INF is refused; one that resolves to /WEB-INF/web.xml serves it.
func fakeRewrite(vulnerable bool) http.Handler {
	normalize := func(p string) string {
		if strings.Contains(p, "..") {
			return path.Clean(p)
		}
		return p
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><body><a href="/download?file=report.txt">report</a></body></html>`)
			return
		case "/download":
		default:
			http.NotFound(w, r)
			return
		}
		raw := strings.TrimPrefix(r.URL.RawQuery, "file=")
		p := "/files/" + raw
		if i := strings.IndexByte(p, ';'); i >= 0 {
			p = p[:i]
		}
		if vulnerable {
			p, _ = url.PathUnescape(normalize(p))
		} else {
			d, _ := url.PathUnescape(p)
			p = normalize(d)
		}
		switch {
		case strings.HasPrefix(strings.ToUpper(p), "/WEB-INF"):
			http.NotFound(w, r)
		case path.Clean(p) == "/WEB-INF/web.xml":
			fmt.Fprint(w, `<?xml version="1.0"?><web-app version="4.0"><display-name>x</display-name></web-app>`)
		case path.Clean(p) == "/files/report.txt":
			fmt.Fprint(w, "Quarterly report")
		default:
			http.NotFound(w, r)
		}
	})
}

func TestTomcatRewrite(t *testing.T) {
	for _, vulnerable := range []bool{true, false} {
		t.Run(fmt.Sprint("vulnerable=", vulnerable), func(t *testing.T) {
			srv := httptest.NewServer(fakeRewrite(vulnerable))
			t.Cleanup(srv.Close)
			rep := enginetest.RunWith(t, srv.URL+"/", engine.Safe, engine.Settings{Assume: []string{"language:java"}},
				recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 1}, TomcatRewrite{})
			var got []string
			for _, f := range rep.Findings {
				if f.RuleID == ruleTomcatRewrite {
					got = append(got, f.Location.Parameter+" "+f.Evidence.Data["depth"]+" "+f.Evidence.Payload)
				}
			}
			want := "[]"
			if vulnerable {
				want = "[file 1 %2e%2e/WEB-INF/web.xml;]"
			}
			if fmt.Sprint(got) != want {
				t.Errorf("got %v, want %s", got, want)
			}
		})
	}
}
