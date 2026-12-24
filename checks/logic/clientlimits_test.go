package logic_test

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/logic"
	"github.com/adcaudill/yawast2/internal/apidesc"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/inject"
)

// app is a site whose pages set limits. mode is how its server treats
// values past them: "none" (takes them), "refuse" (the form again, with
// what was typed and what's wrong), "flash" (sent back to the form, which
// shows that once), "clamp" (brings them within the limits), "quiet"
// (takes them, but shows nothing).
type app struct {
	mu       sync.Mutex
	mode     string
	bookings []url.Values
	flash    url.Values
	profile  url.Values
	cart     int
	price    string
	posts    int
	items    []map[string]any
}

const bookingForm = `<form method="post" action="/book"><p>%s</p>
<input name="guest" maxlength="30" required value="%s"> <input type="number" name="people" min="1" max="8" required value="%s">
<input type="date" name="day" min="2030-01-01" max="2030-12-31" value="%s">
<select name="room"><option value="">Pick</option><option>Garden</option><option>Attic</option></select> <button>Book it</button></form>`

func (a *app) wrong(v url.Values) string {
	n, _ := strconv.Atoi(v.Get("people"))
	switch {
	case n < 1 || n > 8:
		return "People must be between 1 and 8, not " + v.Get("people")
	case len(v.Get("guest")) > 30:
		return "Guest is too long"
	case v.Get("day") < "2030-01-01" || v.Get("day") > "2030-12-31":
		return v.Get("day") + " is not available"
	case v.Get("room") != "Garden" && v.Get("room") != "Attic":
		return v.Get("room") + " is not a valid choice"
	}
	return ""
}

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	_ = r.ParseForm()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	esc := html.EscapeString
	form := func(msg string, v url.Values) {
		fmt.Fprintf(w, bookingForm, esc(msg), esc(v.Get("guest")), esc(v.Get("people")), esc(v.Get("day")))
	}
	if r.Method != http.MethodGet {
		a.posts++
	}
	strict := a.mode == "refuse" || a.mode == "flash"
	switch r.Method + " " + r.URL.Path {
	case "GET /new":
		v := a.flash
		msg := ""
		if v != nil {
			msg = a.wrong(v)
		}
		a.flash = nil
		form(msg, v)
	case "POST /book":
		v := r.PostForm
		if bad := a.wrong(v); bad != "" {
			switch a.mode {
			case "refuse":
				form(bad, v)
				return
			case "flash":
				a.flash = v
				http.Redirect(w, r, "/new", http.StatusFound)
				return
			case "clamp":
				n, _ := strconv.Atoi(v.Get("people"))
				v.Set("people", strconv.Itoa(min(8, max(1, n))))
				if len(v.Get("guest")) > 30 {
					v.Set("guest", v.Get("guest")[:30])
				}
				if a.wrong(v) != "" {
					v.Set("day", "2030-01-01")
					v.Set("room", "Attic")
				}
			}
		}
		if a.mode == "quiet" {
			fmt.Fprint(w, "<p>Thank you, your booking was received.</p>")
			return
		}
		a.bookings = append(a.bookings, v)
		http.Redirect(w, r, "/bookings", http.StatusFound)
	case "GET /bookings":
		fmt.Fprint(w, "<h1>Bookings</h1><table>")
		for i, b := range a.bookings {
			fmt.Fprintf(w, "<tr><td>#%d</td><td>%s</td><td>%s people</td><td>%s</td><td>%s</td></tr>", i, esc(b.Get("guest")), esc(b.Get("people")), esc(b.Get("day")), esc(b.Get("room")))
		}
		fmt.Fprint(w, "</table>")
	case "GET /mug":
		fmt.Fprint(w, `<h1>A mug</h1><form method="post" action="/basket"><input type="hidden" name="unit_price" value="45.00"><input type="number" name="qty" min="1" max="73" value="1"><button>Add to basket</button></form>`)
	case "POST /basket":
		n, _ := strconv.Atoi(r.PostForm.Get("qty"))
		if strict && (n < 1 || n > 73) {
			if a.mode == "flash" {
				http.Redirect(w, r, "/basket", http.StatusFound) // without a word
				return
			}
			fmt.Fprintf(w, "<p>Mug: %d is not allowed</p>", n)
			return
		}
		if a.mode == "clamp" {
			n = min(73, max(1, n))
		}
		a.cart += n
		a.price = "45.00"
		if a.mode == "none" {
			a.price = r.PostForm.Get("unit_price")
		}
		http.Redirect(w, r, "/basket", http.StatusFound)
	case "GET /basket":
		p, _ := strconv.ParseFloat(a.price, 64)
		fmt.Fprintf(w, "<ul><li>Mug: $%.2f each</li><li>Quantity: %d</li></ul>", p, a.cart)
	case "GET /profile":
		fmt.Fprintf(w, `<h1>Edit profile</h1><form method="post" action="/profile"><input name="bio" value="%s"><input type="number" name="age" min="18" max="120" value="%s"><input name="plan" readonly value="%s"><input name="motto" value=""><button>Save profile</button></form>`,
			esc(a.profile.Get("bio")), esc(a.profile.Get("age")), esc(a.profile.Get("plan")))
	case "POST /profile":
		n, _ := strconv.Atoi(r.PostForm.Get("age"))
		if a.mode == "none" {
			a.profile = r.PostForm
		} else if n >= 18 && n <= 120 {
			a.profile.Set("age", r.PostForm.Get("age"))
		}
		http.Redirect(w, r, "/profile", http.StatusFound)
	case "POST /api/rooms":
		var it map[string]any
		_ = json.NewDecoder(r.Body).Decode(&it)
		w.Header().Set("Content-Type", "application/json")
		beds, _ := it["beds"].(float64)
		if strict && (beds < 1 || beds > 4 || !slices.Contains([]any{"open", "closed"}, it["state"])) {
			if a.mode == "refuse" {
				w.WriteHeader(422)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "beds must be 1 to 4", "beds": beds, "state": it["state"]})
			return
		}
		if a.mode == "clamp" {
			it["beds"], it["state"] = min(4, max(1, beds)), "open"
		}
		it["id"] = len(a.items)
		a.items = append(a.items, it)
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(it)
	default:
		if i, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/api/rooms/")); err == nil && i < len(a.items) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(a.items[i])
			return
		}
		http.NotFound(w, r)
	}
}

const spec = `{"openapi":"3.0.0","info":{"title":"Rooms","version":"1"},"paths":{"/api/rooms":{"post":{"requestBody":{"content":{"application/json":{"schema":
{"type":"object","properties":{"label":{"type":"string"},"beds":{"type":"integer","minimum":1,"maximum":4},"state":{"type":"string","enum":["open","closed"]}}}}}},"responses":{"201":{"description":"made"}}}}}}`

func TestClientLimits(t *testing.T) {
	all := []string{
		"logic.client-only.choice /api/rooms", "logic.client-only.choice /book", "logic.client-only.negative /api/rooms",
		"logic.client-only.negative /basket", "logic.client-only.negative /book", "logic.client-only.price /basket",
		"logic.client-only.range /api/rooms", "logic.client-only.range /basket", "logic.client-only.range /book", "logic.client-only.range /profile",
		"logic.client-only.read-only /profile", "logic.client-only.text /book",
	}
	for _, tc := range []struct {
		mode string
		want []string
	}{
		{"none", all}, {"refuse", nil}, {"flash", nil}, {"clamp", nil}, {"quiet", nil},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			t.Parallel()
			a := &app{mode: tc.mode, price: "45.00", profile: url.Values{"bio": {"I read."}, "age": {"40"}, "plan": {"Basic"}}}
			if tc.mode == "quiet" {
				a.price = "0"
			}
			srv := httptest.NewServer(a)
			defer srv.Close()
			var seed enginetest.Seed
			for _, p := range []string{"/new", "/mug", "/profile"} {
				if tc.mode == "quiet" && p != "/new" {
					continue
				}
				res, err := http.Get(srv.URL + p)
				if err != nil {
					t.Fatal(err)
				}
				var b strings.Builder
				_, _ = fmt.Fprint(&b, readAll(res))
				u, _ := url.Parse(srv.URL + p)
				_, forms := htmlx.Parse(u, []byte(b.String()))
				for _, f := range forms {
					seed.Forms = append(seed.Forms, facts.Form{Page: u, Form: f})
					seed.Points = append(seed.Points, inject.FromForm(f, "form@"+u.String())...)
				}
			}
			if tc.mode != "quiet" {
				u, _ := url.Parse(srv.URL + "/openapi.json")
				d, err := apidesc.ParseOpenAPI(u, []byte(spec))
				if err != nil {
					t.Fatal(err)
				}
				seed.Points = append(seed.Points, d.Points...)
			}
			rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, seed, logic.ClientLimits{})
			var got []string
			for _, f := range rep.Findings {
				u, _ := url.Parse(f.Location.URL)
				got = append(got, f.RuleID+" "+u.Path)
				if tc.mode != "none" {
					t.Logf("%s %v %q", f.RuleID, f.Evidence.Data, f.Evidence.Highlight)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("found\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
			if a.profile.Encode() != (url.Values{"bio": {"I read."}, "age": {"40"}, "plan": {"Basic"}}).Encode() &&
				a.profile.Encode() != (url.Values{"bio": {"I read."}, "age": {"40"}, "plan": {"Basic"}, "motto": {""}}).Encode() {
				t.Errorf("the profile wasn't put back: %v", a.profile)
			}
			if a.posts > 40 {
				t.Errorf("%d submissions", a.posts)
			}
			t.Logf("%d submissions", a.posts)
		})
	}
}

func readAll(res *http.Response) string {
	defer func() { _ = res.Body.Close() }()
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := res.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			return b.String()
		}
	}
}
