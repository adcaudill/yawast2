package discovery

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/dsstore/dsstoretest"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func TestDSStore(t *testing.T) {
	t.Parallel()
	var rootHits atomic.Int32
	files := map[string][]byte{
		"/.DS_Store":           dsstoretest.File("admin-old/", "notes.html", "photo", "soft/"),
		"/admin-old/.DS_Store": dsstoretest.File("config.php.bak", "login.php"),
		"/legacy/.DS_Store":    dsstoretest.File("default.aspx", "default.aspx.bak"),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.DS_Store" {
			rootHits.Add(1)
		}
		if b, ok := files[r.URL.Path]; ok {
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(b)
			return
		}
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><a href="/legacy/default.aspx">legacy</a></html>`)
		case "/legacy/default.aspx", "/notes.html":
			fmt.Fprint(w, `<html>page</html>`)
		case "/soft/.DS_Store":
			fmt.Fprint(w, `<html>Welcome</html>`) // not a .DS_Store
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var pages, points []string
	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, DSStore{}, Crawl{MaxPages: 20},
		DSStore{Crawled: true}, capture{pages: &pages, points: &points})

	got := map[string]string{}
	for _, f := range enginetest.Find(rep, ruleDSStore) {
		got[f.Key] = f.CheckID + " " + f.Evidence.Data["names"]
	}
	want := map[string]string{
		"/.DS_Store":           "discovery.ds-store admin-old/, notes.html, photo, soft/",
		"/admin-old/.DS_Store": "discovery.ds-store config.php.bak, login.php",
		"/legacy/.DS_Store":    "discovery.ds-store.crawled default.aspx, default.aspx.bak",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("findings:\n got %v\nwant %v", got, want)
	}
	if !strings.Contains(" "+strings.Join(pages, " ")+" ", " /notes.html ") {
		t.Errorf("name listed in .DS_Store not crawled: %v", pages)
	}
	if n := rootHits.Load(); n != 1 {
		t.Errorf("/.DS_Store requested %d times, want 1", n)
	}
}
