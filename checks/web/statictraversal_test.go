package web_test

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
	"github.com/adcaudill/yawast2/checks/web"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// staticSite serves /static/ from /srv/static; vulnerable decodes the path
// after checking it for "..", so ..%2f climbs out.
func staticSite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.URL.EscapedPath()
		switch {
		case raw == "/":
			fmt.Fprint(w, `<html><head><link rel="stylesheet" href="/static/app.css"></head></html>`)
		case strings.HasPrefix(raw, "/static/"):
			if strings.Contains(raw, "../") {
				http.NotFound(w, r)
				return
			}
			dec, _ := url.PathUnescape(strings.TrimPrefix(raw, "/static/"))
			if !vulnerable {
				dec = strings.TrimPrefix(path.Clean("/"+dec), "/")
				if strings.HasPrefix(dec, "..") {
					http.NotFound(w, r)
					return
				}
			}
			if path.Clean("/srv/static/"+dec) == "/etc/passwd" {
				fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
				return
			}
			fmt.Fprint(w, "body{}")
		default:
			http.NotFound(w, r)
		}
	})
}

func TestStaticTraversal(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(staticSite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 5}, web.StaticTraversal{})
		srv.Close()
		fs := enginetest.Find(rep, "http.static-traversal")
		if (len(fs) == 1) != vulnerable {
			t.Errorf("vulnerable %v: %v", vulnerable, fs)
		}
		if vulnerable && len(fs) == 1 && fs[0].Evidence.Data["technique"] != "encoded-slash" {
			t.Errorf("technique %q", fs[0].Evidence.Data["technique"])
		}
	}
}
