package apps

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// liferaySite answers as Liferay; vulnerable passes the redirect and both
// reflections through as the affected releases do, otherwise escapes them.
func liferaySite(vulnerable bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/html/common/forward_jsp.jsp":
			target := r.URL.Query().Get("FORWARD_URL")
			if !vulnerable || !strings.Contains(target, "�@") {
				target = "/"
			}
			w.Header().Set("Location", strings.ReplaceAll(target, "�", "?"))
			w.WriteHeader(http.StatusFound)
		case "/o/marketplace-app-manager-web/icon.jsp", "/o/blogs-web/blogs/entry_cover_image_caption.jsp":
			v := r.URL.Query().Get("iconURL") + r.URL.Query().Get("coverImageURL")
			if !vulnerable {
				v = strings.NewReplacer(`"`, "&#34;", "<", "&lt;", ">", "&gt;").Replace(v)
			}
			w.Header().Set("Content-Type", "text/html;charset=UTF-8")
			fmt.Fprintf(w, `<div class="sticker sticker-xl" style="background-image: url(%s)"></div>`, v)
		default:
			w.Header().Set("Content-Type", "text/html;charset=UTF-8")
			fmt.Fprint(w, `<html><script>Liferay.authToken = 'abc';</script></html>`)
		}
	})
}

func TestLiferay(t *testing.T) {
	t.Parallel()
	for _, vulnerable := range []bool{true, false} {
		srv := httptest.NewServer(liferaySite(vulnerable))
		rep := enginetest.Run(t, srv.URL+"/", engine.Safe, Liferay{})
		srv.Close()
		var got []string
		for _, f := range rep.Findings {
			got = append(got, f.RuleID)
		}
		slices.Sort(got)
		want := "[]"
		if vulnerable {
			want = "[" + ruleLiferayRedirect + " " + ruleLiferayIconXSS + " " + ruleLiferayBlogsXSS + "]"
		}
		if fmt.Sprint(got) != want {
			t.Errorf("vulnerable %v: %v, want %s", vulnerable, got, want)
		}
	}
}

// TestLiferayOther: a site that isn't Liferay is left alone, even one
// that reflects.
func TestLiferayOther(t *testing.T) {
	t.Parallel()
	site := liferaySite(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			fmt.Fprint(w, "<html>hello</html>")
			return
		}
		site.ServeHTTP(w, r)
	}))
	defer srv.Close()
	if rep := enginetest.Run(t, srv.URL+"/", engine.Safe, Liferay{}); len(rep.Findings) != 0 {
		t.Errorf("not Liferay: %v", rep.Findings)
	}
}
