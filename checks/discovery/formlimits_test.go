package discovery_test

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/logic"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/inject"
)

// orderPage's limits are in its script alone: a code like AB-1234, one to
// twenty copies, a note of up to forty characters. Its button works once
// for each load, as many do.
const orderPage = `<!doctype html><form method="post" action="/orders" novalidate>
<input name="code" placeholder="AB-1234"><input name="copies"><input name="note"><button>Send order</button></form><script>
document.querySelector('form').addEventListener('submit', function (ev) {
  var f = ev.target, ok = true;
  function check(name, good) { f[name].classList.toggle('is-invalid', !good); ok = ok && good; }
  check('code', /^[A-Z]{2}-\d{4}$/.test(f.code.value));
  check('copies', /^\d+$/.test(f.copies.value) && +f.copies.value >= 1 && +f.copies.value <= 20);
  check('note', f.note.value.length <= 40);
  if (!ok) { ev.preventDefault(); return; }
  setTimeout(function () { f.querySelector('button').disabled = true; }, 0);
});</script>`

// ratePage sends JSON from script, its fields known by id.
const ratePage = `<!doctype html><form><input id="title"><input id="stars" type="number"><button type="submit">Save rating</button><p id="err"></p></form><script>
document.querySelector('form').addEventListener('submit', function (ev) {
  ev.preventDefault();
  var stars = Number(document.getElementById('stars').value);
  if (!(stars >= 1 && stars <= 5)) { document.getElementById('stars').setAttribute('aria-invalid', 'true'); return; }
  document.getElementById('stars').removeAttribute('aria-invalid');
  fetch('/api/ratings', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({title: document.getElementById('title').value, stars: stars})});
});</script>`

// itemPage is one of many alike, each with one field that takes anything.
const itemPage = `<!doctype html><form method="post" action="/item/%[1]s/label"><input name="label_%[1]s"><button>Save</button></form>`

type limitSite struct {
	mu     sync.Mutex
	strict bool
	posts  []string
	orders []url.Values
}

func (s *limitSite) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w.Header().Set("Content-Type", "text/html")
	if id, ok := strings.CutPrefix(r.URL.Path, "/item/"); ok && r.Method == http.MethodGet {
		fmt.Fprintf(w, itemPage, html.EscapeString(id))
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /order":
		fmt.Fprint(w, orderPage)
	case "GET /rate":
		fmt.Fprint(w, ratePage)
	case "POST /orders":
		_ = r.ParseForm()
		s.posts = append(s.posts, r.PostForm.Encode())
		n, err := strconv.Atoi(r.PostForm.Get("copies"))
		if err != nil || !regexp.MustCompile(`^[A-Z]{2}-\d{4}`).MatchString(r.PostForm.Get("code")) ||
			s.strict && (n < 1 || n > 20 || len(r.PostForm.Get("note")) > 40 || len(r.PostForm.Get("code")) != 7) {
			fmt.Fprint(w, "<p>That isn't a valid order.</p>")
			return
		}
		s.orders = append(s.orders, r.PostForm)
		http.Redirect(w, r, "/orders", http.StatusFound)
	case "GET /orders":
		for _, o := range s.orders {
			fmt.Fprintf(w, "<li>%s: %s copies (%s)</li>", html.EscapeString(o.Get("code")), html.EscapeString(o.Get("copies")), html.EscapeString(o.Get("note")))
		}
	case "POST /api/ratings":
		var v map[string]any
		_ = json.NewDecoder(r.Body).Decode(&v)
		s.posts = append(s.posts, fmt.Sprint(v))
		w.Header().Set("Content-Type", "application/json")
		if n, _ := v["stars"].(float64); s.strict && (n < 1 || n > 5) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		v["id"] = 7
		_ = json.NewEncoder(w).Encode(v)
	default:
		http.NotFound(w, r)
	}
}

// look keeps what the scan knows once the forms were tried.
type look struct {
	client *[]facts.ClientForm
	points *[]inject.Point
	posts  func() int
	before *int
}

func (look) Meta() engine.Meta {
	return engine.Meta{ID: "test.look", Name: "look", Description: "test", Phase: engine.PhaseAnalysis, After: []string{"discovery.form-limits"}}
}

func (l look) Run(_ context.Context, env *engine.Env) error {
	*l.client = engine.Slice(env.KB, facts.ClientForms)
	*l.points = facts.InjectionPoints(env)
	*l.before = l.posts()
	return nil
}

func TestFormLimits(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("starts a browser")
	}
	for _, strict := range []bool{false, true} {
		t.Run(fmt.Sprintf("strict=%v", strict), func(t *testing.T) {
			t.Parallel()
			site := &limitSite{strict: strict}
			srv := httptest.NewServer(site)
			defer srv.Close()
			var seed enginetest.Seed
			pages := map[string]string{"/order": orderPage, "/rate": ratePage}
			for _, id := range []string{"1", "2", "3", "4", "5"} {
				pages["/item/"+id] = fmt.Sprintf(itemPage, id)
			}
			for p, src := range pages {
				u, _ := url.Parse(srv.URL + p)
				_, forms := htmlx.Parse(u, []byte(src))
				seed.Forms = append(seed.Forms, facts.Form{Page: u, Form: forms[0]})
				if p == "/order" {
					seed.Points = append(seed.Points, inject.FromForm(forms[0], "form@"+u.String())...)
				}
			}
			var client []facts.ClientForm
			var points []inject.Point
			var before int
			rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, seed, discovery.FormLimits{},
				look{&client, &points, func() int { site.mu.Lock(); defer site.mu.Unlock(); return len(site.posts) }, &before}, logic.ClientLimits{})
			if !browserAvailable(rep) {
				t.Skip("no browser")
			}
			if before != 0 {
				t.Errorf("trying the forms sent the site %d of them: %v", before, site.posts)
			}
			limits, items := map[string]string{}, 0
			for _, c := range client {
				if strings.HasPrefix(c.Page.Path, "/item/") {
					items++
				}
				for _, l := range c.Limits {
					limits[l.Field+" "+l.Kind] = l.Limit
				}
			}
			for k, want := range map[string]string{"copies minimum": "1", "copies maximum": "20", "note maximum length": "40", "code format": "the page's script",
				"#stars minimum": "1", "#stars maximum": "5"} {
				if limits[k] != want {
					t.Errorf("%s = %q, want %q", k, limits[k], want)
				}
			}
			if len(limits) != 6 {
				t.Errorf("limits: %v", limits)
			}
			if items != 3 {
				t.Errorf("%d forms alike tried, want 3", items)
			}
			// The other checks use a code the page takes, and test the API.
			code, api := false, false
			for _, p := range points {
				if p.Name == "note" && p.Body.Get("code") == "AB-1234" {
					code = true
				}
				if p.Name == "stars" && p.Location == inject.LocJSON && p.URL.Path == "/api/ratings" {
					api = true
				}
			}
			if !code || !api {
				t.Errorf("points: code %v, api %v", code, api)
			}
			var got []string
			for _, f := range rep.Findings {
				u, _ := url.Parse(f.Location.URL)
				got = append(got, f.RuleID+" "+u.Path)
				if !strings.Contains(f.Evidence.Data["limits"], "script") {
					t.Errorf("limits: %v", f.Evidence.Data)
				}
			}
			slices.Sort(got)
			var want []string
			if !strict {
				want = []string{"logic.client-only.negative /api/ratings", "logic.client-only.negative /orders", "logic.client-only.range /api/ratings",
					"logic.client-only.range /orders", "logic.client-only.text /orders"}
			}
			if !slices.Equal(got, want) {
				t.Errorf("found %v, want %v; posts:\n%s", got, want, strings.Join(site.posts, "\n"))
			}
		})
	}
}
