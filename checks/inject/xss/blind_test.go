package xss_test

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/inject/xss"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/oob/oobtest"
)

// desk is a site whose forms only say thank you: what they store is shown
// on the staff's pages, which the scan has no link to.
type desk struct {
	mu     sync.Mutex
	stored map[string][]string // by input
	bio    string
}

func (d *desk) add(k, v string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stored[k] = append(d.stored[k], v)
}

// staff are the staff's pages, by the input they show: how each value is
// written.
var staff = map[string]func(string) string{
	"text": func(v string) string { return "<li>" + v + "</li>" },
	"attr": func(v string) string { return `<input value="` + strings.ReplaceAll(v, "'", "&#39;") + `">` },
	"area": func(v string) string { return "<textarea>" + v + "</textarea>" },
	"single": func(v string) string {
		return "<script>var a = '" + strings.ReplaceAll(v, "<", "") + "'; var ok = 1</script>"
	},
	"double": func(v string) string {
		return `<script>var a = "` + strings.ReplaceAll(v, "<", "") + `"; var ok = 1</script>`
	},
	"short": func(v string) string { return "<li>" + v + "</li>" },
	"safe":  func(v string) string { return "<li>" + html.EscapeString(v) + "</li>" },
	"stripped": func(v string) string {
		return "<li>" + regexp.MustCompile(`\son\w+=`).ReplaceAllString(v, " x=") + "</li>"
	},
	"bio":   func(v string) string { return "<li>" + v + "</li>" },
	"agent": func(v string) string { return "<li>" + v + "</li>" },
}

func (d *desk) handler() http.Handler {
	mux := http.NewServeMux()
	page := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, "<html><body>"+body+"</body></html>")
	}
	inputs := []string{"text", "attr", "area", "single", "double", "short", "safe", "stripped"}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		d.add("agent", r.UserAgent())
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		links := `<a href="/profile">Profile</a>`
		for _, k := range inputs {
			links += `<a href="/send/` + k + `">` + k + `</a>`
		}
		page(w, links)
	})
	mux.HandleFunc("/send/{kind}", func(w http.ResponseWriter, r *http.Request) {
		k := r.PathValue("kind")
		if r.Method == http.MethodPost {
			d.add(k, r.FormValue("message"))
			page(w, "<p>Thank you.</p>")
			return
		}
		limit := ""
		if k == "short" {
			limit = ` maxlength="110"`
		}
		page(w, `<form method="post"><input name="message"`+limit+`><button>Send</button></form>`)
	})
	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		was := d.bio
		if r.Method == http.MethodPost {
			d.bio = r.FormValue("bio")
			d.stored["bio"] = append(d.stored["bio"], d.bio)
		}
		d.mu.Unlock()
		page(w, `<form method="post"><textarea name="bio">`+html.EscapeString(was)+`</textarea><button>Save</button></form>`)
	})
	return mux
}

// staffLooks opens each staff page in a browser, as staff would once the
// scan's checks are done. The out-of-band hosts, which don't resolve here,
// lead to a server that tells the fake interactsh server what it got.
type staffLooks struct {
	d   *desk
	srv *oobtest.Server
}

func (staffLooks) Meta() engine.Meta {
	return engine.Meta{ID: "test.staff", Name: "staff", Description: "test fixture", Phase: engine.PhaseFinal, Intrusiveness: engine.Safe}
}

func (l staffLooks) Run(ctx context.Context, env *engine.Env) error {
	got := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		parts := strings.SplitN(r.URL.Path, "/", 3) // /<host>/<what the script asked for>
		if len(parts) != 3 {
			return
		}
		r.URL.Path = "/" + parts[2]
		r.RequestURI = ""
		raw, _ := httputil.DumpRequest(r, false)
		l.srv.Hit(parts[1], "http", "198.51.100.20", string(raw))
	}))
	defer got.Close()
	host := regexp.MustCompile(`//([a-z0-9]{33}\.` + regexp.QuoteMeta(oobtest.TestDomain) + `)`)
	pages := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kind := strings.TrimPrefix(r.URL.Path, "/staff/")
		body := ""
		l.d.mu.Lock()
		for _, v := range l.d.stored[kind] {
			if strings.Contains(v, "new(Image)") { // only the blind check's
				body += staff[kind](v)
			}
		}
		l.d.mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, host.ReplaceAllString(body, "//"+strings.TrimPrefix(got.URL, "http://")+"/$1"))
	}))
	defer pages.Close()
	// A gateway looks up, then fetches, every host it finds in what's safe.
	l.d.mu.Lock()
	for _, v := range l.d.stored["safe"] {
		l.srv.HitAll(v, "dns", "198.51.100.9")
		for _, m := range host.FindAllStringSubmatch(v, -1) {
			l.srv.Hit(m[1], "http", "198.51.100.9", "GET / HTTP/1.1\r\nHost: "+m[1]+"\r\n\r\n")
		}
	}
	l.d.mu.Unlock()
	pool, done := env.Browser()
	defer done()
	for kind := range staff {
		tab, err := pool.NewTab(ctx, nil)
		if err != nil {
			return err
		}
		_ = tab.Navigate(ctx, pages.URL+"/staff/"+kind+"?ticket=secret")
		time.Sleep(300 * time.Millisecond)
		tab.Close()
	}
	return nil
}

// leftover changes the profile after the crawl, as a check that stores its
// own values does.
type leftover struct{ d *desk }

func (leftover) Meta() engine.Meta {
	return engine.Meta{ID: "test.leftover", Name: "leftover", Description: "test fixture", Phase: engine.PhaseActive, Intrusiveness: engine.Safe}
}

func (l leftover) Run(context.Context, *engine.Env) error {
	l.d.mu.Lock()
	defer l.d.mu.Unlock()
	l.d.bio = "yw-another-check"
	return nil
}

// TestBlind: a script stored through each input runs on the staff's pages,
// in every context they show it in, and names the page; where the page
// encodes it, or a gateway only fetches the address, nothing is reported.
// The profile is as it was afterwards.
func TestBlind(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	d := &desk{stored: map[string][]string{}, bio: "Gardener"}
	srv := httptest.NewServer(d.handler())
	defer srv.Close()
	o := oobtest.New()
	defer o.Close()
	rep := enginetest.RunWith(t, srv.URL+"/", engine.Dangerous, engine.Settings{OOB: o.Session(t), OOBWait: time.Second},
		recon.Root{}, discovery.Crawl{MaxPages: 30, MaxDepth: 2}, leftover{d}, xss.Blind{}, staffLooks{d, o})
	got := map[string]string{}
	for _, f := range enginetest.Find(rep, "inject.xss.blind") {
		on := f.Evidence.Data["ran_on"]
		if strings.Contains(on, "secret") {
			t.Errorf("the page's query was sent: %s", on)
		}
		i := strings.Index(on, "/staff/")
		got[strings.TrimPrefix(f.Location.URL, srv.URL)+" "+f.Location.Parameter] = on[max(i, 0):]
	}
	want := map[string]string{
		"/send/text message": "/staff/text", "/send/attr message": "/staff/attr", "/send/area message": "/staff/area",
		"/send/single message": "/staff/single", "/send/double message": "/staff/double",
		"/send/short message": "", // no room for the page
		"/profile bio":        "/staff/bio",
		"/ User-Agent":        "/staff/agent",
	}
	for k, w := range want {
		if g, ok := got[k]; !ok || g != w {
			t.Errorf("%s: ran on %q (found: %v), want %q", k, g, ok, w)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok && !strings.HasSuffix(k, " User-Agent") {
			t.Errorf("unexpected: %s", k)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.bio != "Gardener" || !slices.ContainsFunc(d.stored["bio"], func(v string) bool { return strings.HasPrefix(v, "Gardener") && strings.Contains(v, "new(Image)") }) {
		t.Errorf("the profile: %q, after %q", d.bio, d.stored["bio"])
	}
	for _, v := range d.stored["text"] {
		if strings.Contains(v, "</script>") {
			t.Errorf("sent %q", v)
		}
	}
	notes := ""
	for _, c := range rep.Checks {
		if c.ID == "inject.xss.blind" {
			notes = strings.Join(c.Notes, " ")
		}
	}
	if !strings.Contains(notes, "POST /send/text") || !strings.Contains(notes, "put them back at the end of the scan: POST /profile") || strings.Contains(notes, "couldn't put back") {
		t.Errorf("notes: %s", notes)
	}
}

// TestBlindNeedsOOB: without --oob nothing is stored, and below
// --level dangerous the check doesn't run.
func TestBlindNeedsOOB(t *testing.T) {
	t.Parallel()
	o := oobtest.New()
	defer o.Close()
	for _, tt := range []struct {
		level engine.Intrusiveness
		set   engine.Settings
	}{{engine.Dangerous, engine.Settings{}}, {engine.Intrusive, engine.Settings{OOB: o.Session(t), OOBWait: time.Millisecond}}} {
		d := &desk{stored: map[string][]string{}}
		srv := httptest.NewServer(d.handler())
		enginetest.RunWith(t, srv.URL+"/", tt.level, tt.set, recon.Root{}, discovery.Crawl{MaxPages: 30, MaxDepth: 2}, xss.Blind{})
		srv.Close()
		for k, vs := range d.stored {
			for _, v := range vs {
				if strings.Contains(v, "new(Image)") {
					t.Errorf("%v: %s was sent %q", tt.level, k, v)
				}
			}
		}
	}
}
