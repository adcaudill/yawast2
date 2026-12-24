package engine_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func set(vs ...string) map[string]bool {
	m := map[string]bool{}
	for _, v := range vs {
		m[v] = true
	}
	return m
}

func TestAreaApart(t *testing.T) {
	t.Parallel()
	page := func(p string) *engine.Area { return &engine.Area{Path: p, Answers: set(p + "/edit"), Shows: set(p)} }
	one := page("/books/lab/page/one")
	for _, c := range []struct {
		name string
		b    *engine.Area
		want bool
	}{
		{"another page", page("/books/lab/page/two"), true},
		{"a page whose name begins the same", page("/books/lab/page/one-more"), true},
		{"itself", one, false},
		{"the book its address is in", page("/books/lab"), false},
		{"anywhere", nil, false},
		{"another form of the same record", &engine.Area{Path: "/favourites", Same: set("/books/lab/page/one")}, false},
		{"shown in the form's page", &engine.Area{Path: "/profile", Shows: set("/books/lab/page/one/edit")}, false},
		{"answers with a page that shows it", &engine.Area{Path: "/profile", Answers: set("/books/lab/page/one")}, false},
	} {
		if one.Apart(c.b) != c.want || c.b.Apart(one) != c.want {
			t.Errorf("%s: apart %v and %v, want %v", c.name, one.Apart(c.b), c.b.Apart(one), c.want)
		}
	}
}

// Checks write side by side in areas apart, one at a time in the same one
// or where that isn't known, and after those that need records as they
// were.
func TestWritesSideBySide(t *testing.T) {
	t.Parallel()
	a, b := &engine.Area{Path: "/a"}, &engine.Area{Path: "/b"}
	var s steps
	writer := func(id string, areas ...*engine.Area) engine.Check {
		return queueCheck{id: "test." + id, phase: engine.PhaseActive, run: func(ctx context.Context, env *engine.Env) {
			left := slices.Clone(areas)
			for len(left) > 0 {
				i, end := env.BeginWritesIn(ctx, left...)
				name := "anywhere"
				if left[i] != nil {
					name = left[i].Path
				}
				step(&s, 60*time.Millisecond)(id+name)(ctx, env)
				end()
				left = slices.Delete(left, i, i+1)
			}
		}}
	}
	enginetest.Run(t, "http://127.0.0.1:1/", engine.Intrusive, writer("p", a, b, nil), writer("q", a, b, nil),
		writesCheck{queueCheck{id: "test.z", phase: engine.PhaseActive, run: step(&s, 20*time.Millisecond)("z")}},
		queueCheck{id: "test.r", phase: engine.PhaseActive, run: step(&s, 50*time.Millisecond)("r")})
	overlap := func(x, y string) bool { return s.before(x+" starts", y+" ends") && s.before(y+" starts", x+" ends") }
	if !overlap("p/a", "q/b") || !overlap("p/b", "q/a") {
		t.Errorf("areas apart weren't written side by side: %q", s.s)
	}
	for _, x := range []string{"p/a", "p/b", "panywhere"} {
		if overlap(x, "qanywhere") || (x != "panywhere" && overlap(x, "q"+x[1:])) {
			t.Errorf("%s overlaps: %q", x, s.s)
		}
		if !s.before("z ends", x+" starts") || !s.before("r ends", x+" starts") {
			t.Errorf("%s began before the checks that go first: %q", x, s.s)
		}
	}
}

// Once the site's database has undone requests sent side by side, checks
// write one at a time.
func TestSharingStopsOnConflicts(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, "SQLSTATE[HY000]: database is locked")
	}))
	defer srv.Close()
	var s steps
	check := func(id string) engine.Check {
		return queueCheck{id: "test." + id, phase: engine.PhaseActive, run: func(ctx context.Context, env *engine.Env) {
			for i, a := range []*engine.Area{{Path: "/first/" + id}, {Path: "/second/" + id}} {
				_, end := env.BeginWritesIn(ctx, a)
				s.add(fmt.Sprint(id, i, " starts"))
				if i == 0 {
					for range 3 {
						_, _ = env.HTTP.Get(ctx, srv.URL)
					}
				}
				time.Sleep(50 * time.Millisecond)
				s.add(fmt.Sprint(id, i, " ends"))
				end()
			}
		}}
	}
	enginetest.Run(t, srv.URL+"/", engine.Intrusive, check("p"), check("q"))
	if !s.before("p0 starts", "q0 ends") || !s.before("q0 starts", "p0 ends") {
		t.Errorf("never side by side: %q", s.s)
	}
	if s.before("p1 starts", "q1 ends") && s.before("q1 starts", "p1 ends") {
		t.Errorf("still side by side after conflicts: %q", s.s)
	}
}
