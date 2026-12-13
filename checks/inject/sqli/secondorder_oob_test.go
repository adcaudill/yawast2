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

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/sqli"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
)

// TestSecondOrderStoredOOB: at --level dangerous with --oob, SQL that looks
// a host up is stored through a form that only creates records (which the
// marker and switching steps can't trace), and its lookup, when a page puts
// the stored author in Oracle SQL, names the field. Below dangerous, no SQL
// is stored.
func TestSecondOrderStoredOOB(t *testing.T) {
	t.Parallel()
	oobSrv := oobtest.New()
	defer oobSrv.Close()
	lookup := regexp.MustCompile(`'\|\|\(SELECT UTL_INADDR\.GET_HOST_ADDRESS\('([^']+)'\)`)
	var mu sync.Mutex
	var authors []string
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<a href="/comments">Comments</a> <a href="/stats">Stats</a>`)
	})
	mux.HandleFunc("/comments", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodPost {
			authors = append(authors, r.PostFormValue("author"))
			http.Redirect(w, r, "/comments", http.StatusSeeOther)
			return
		}
		fmt.Fprintf(w, `<p>%d comments</p><form method="post" action="/comments"><input name="author"><button>Post</button></form>`, len(authors))
	})
	// WHERE author = '<a>': Oracle runs the lookup the stored value holds;
	// errors are hidden.
	mux.HandleFunc("/stats", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		for _, a := range authors {
			if m := lookup.FindStringSubmatch(a); m != nil {
				oobSrv.HitAll(m[1], "dns", "192.0.2.50")
			}
		}
		fmt.Fprint(w, "<p>Stats</p>")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	settings := engine.Settings{OOB: oobSrv.Session(t), OOBWait: 300 * time.Millisecond}
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Dangerous, settings, recon.Root{}, discovery.Crawl{}, sqli.SecondOrder{})
	fs := enginetest.Find(rep, "inject.sqli.second-order")
	if len(fs) != 1 || fs[0].Location.Parameter != "author" || fs[0].Evidence.Data["technique"] != "out-of-band (stored)" ||
		fs[0].Evidence.Data["dbms"] != "Oracle" {
		t.Fatalf("findings: %+v", fs)
	}

	// Intrusive: quotes and markers only.
	mu.Lock()
	authors = nil
	mu.Unlock()
	enginetest.RunWith(t, srv.URL+"/", engine.Intrusive, engine.Settings{OOB: oobSrv.Session(t), OOBWait: 100 * time.Millisecond},
		recon.Root{}, discovery.Crawl{}, sqli.SecondOrder{})
	mu.Lock()
	defer mu.Unlock()
	for _, a := range authors {
		if strings.Contains(a, "SELECT") {
			t.Errorf("SQL stored below dangerous: %q", a)
		}
	}
	if len(authors) == 0 {
		t.Error("nothing stored at intrusive")
	}
}
