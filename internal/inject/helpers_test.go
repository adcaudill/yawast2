package inject_test

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
)

func ex(status int, body string) *httpx.Exchange {
	u, _ := url.Parse("http://x.test/")
	return &httpx.Exchange{Request: &http.Request{URL: u}, Response: &http.Response{StatusCode: status}, Body: []byte(body)}
}

func TestComparer(t *testing.T) {
	a := ex(200, "<html>\n<p>Hello</p>\n<p>Time: 10:01</p>\n</html>")
	b := ex(200, "<html>\n<p>Hello</p>\n<p>Time: 10:02</p>\n</html>")
	c := inject.NewComparer(a, b)
	if c.Stable() {
		t.Error("baselines differ; comparer should not be stable")
	}
	if !c.Same(a, ex(200, "<html>\n<p>Hello</p>\n<p>Time: 11:59</p>\n</html>")) {
		t.Error("dynamic segment should be ignored")
	}
	if c.Same(a, ex(200, "<html>\n<p>Goodbye</p>\n<p>Time: 10:01</p>\n</html>")) {
		t.Error("static change should be detected")
	}
	if c.Same(a, ex(500, string(a.Body))) {
		t.Error("status change should be detected")
	}
	refl := ex(200, "<html>\n<p>Hello</p>\n<p>You searched for x&#39;y</p>\n<p>Time: 10:01</p>\n</html>")
	refl2 := ex(200, "<html>\n<p>Hello</p>\n<p>You searched for </p>\n<p>Time: 10:01</p>\n</html>")
	if !c.Same(refl, refl2, "x'y") {
		t.Error("injected value (HTML-escaped) should be stripped")
	}
}

func fakeDelay(base time.Duration, follows bool, jitter func(int) time.Duration) inject.DelayFunc {
	n := 0
	return func(_ context.Context, secs int) (time.Duration, error) {
		n++
		d := base
		if follows {
			d += time.Duration(secs) * time.Second
		}
		if jitter != nil {
			d += jitter(n)
		}
		return d, nil
	}
}

func TestConfirmDelay(t *testing.T) {
	ctx := context.Background()
	if _, ok, _ := inject.ConfirmDelay(ctx, time.Second, fakeDelay(20*time.Millisecond, true, nil)); !ok {
		t.Error("delay that follows the payload should confirm")
	}
	if _, ok, _ := inject.ConfirmDelay(ctx, time.Second, fakeDelay(20*time.Millisecond, false, nil)); ok {
		t.Error("fast target should not confirm")
	}
	if _, ok, _ := inject.ConfirmDelay(ctx, time.Second, fakeDelay(1500*time.Millisecond, false, nil)); ok {
		t.Error("uniformly slow target should not confirm")
	}
	// A stall that doesn't grow with the delay asked for: a cap, or a
	// payload the server read as a far longer delay.
	capped := func(_ context.Context, secs int) (time.Duration, error) {
		if secs > 0 {
			return 5 * time.Second, nil
		}
		return 10 * time.Millisecond, nil
	}
	if _, ok, _ := inject.ConfirmDelay(ctx, time.Second, capped); ok {
		t.Error("a capped stall should not confirm")
	}
	// One random stall on the first probe only.
	stall := func(n int) time.Duration {
		if n == 1 {
			return 2 * time.Second
		}
		return 0
	}
	if _, ok, _ := inject.ConfirmDelay(ctx, time.Second, fakeDelay(20*time.Millisecond, false, stall)); ok {
		t.Error("a single stall should not confirm")
	}
	// An endpoint slow by its own work (three seconds), where the delay
	// adds on top: confirmed. The same endpoint without injection isn't.
	slowBase := func(injected bool) inject.DelayFunc {
		return func(_ context.Context, secs int) (time.Duration, error) {
			t := 3 * time.Second
			if injected {
				t += time.Duration(secs) * time.Second
			}
			return t, nil
		}
	}
	if _, ok, _ := inject.ConfirmDelay(ctx, time.Second, slowBase(true)); !ok {
		t.Error("a delay on top of a slow endpoint should confirm")
	}
	if _, ok, _ := inject.ConfirmDelay(ctx, time.Second, slowBase(false)); ok {
		t.Error("a slow endpoint alone should not confirm")
	}
	// A payload that reaches three queries, each sleeping (Paid Memberships
	// Pro's order route): three times each delay asked for. Confirmed, the
	// sleep asked for cut to a third so twice it stays in the timeout.
	var asked []int
	thrice := func(_ context.Context, secs int) (time.Duration, error) {
		asked = append(asked, secs)
		if 3*secs > 15 {
			return 0, context.DeadlineExceeded
		}
		return 20*time.Millisecond + time.Duration(3*secs)*time.Second, nil
	}
	if res, ok, _ := inject.ConfirmDelay(ctx, 3*time.Second, thrice); !ok || res.Multiple != 3 || res.Seconds != 1 {
		t.Errorf("a sleep run three times should confirm: %+v %v (asked %v)", res, ok, asked)
	}
	// An endpoint slow at random whose first four timings happened to
	// look like a delay (WordPress's update-core.php?force-check, waiting
	// on wordpress.org: 5.2s, 0.16s, 10.1s, 0.22s for delays of 3, 0, 6,
	// 0), then don't.
	k := 0
	chance := func(_ context.Context, _ int) (time.Duration, error) {
		k++
		return []time.Duration{5167 * time.Millisecond, 164 * time.Millisecond, 10081 * time.Millisecond,
			218 * time.Millisecond, 881 * time.Millisecond, 6470 * time.Millisecond}[(k-1)%6], nil
	}
	if _, ok, _ := inject.ConfirmDelay(ctx, 3*time.Second, chance); ok {
		t.Error("timings that matched by chance once should not confirm")
	}
	// Wandering timing: the controls disagree.
	n := 0
	wander := func(_ context.Context, secs int) (time.Duration, error) {
		n++
		base := []time.Duration{0, 3 * time.Second, 500 * time.Millisecond, 5 * time.Second, 2 * time.Second}[n%5]
		return base + time.Duration(secs)*time.Second, nil
	}
	if _, ok, _ := inject.ConfirmDelay(ctx, time.Second, wander); ok {
		t.Error("controls that disagree should not confirm")
	}
	calls := 0
	_, _, err := inject.ConfirmDelay(ctx, time.Second, func(context.Context, int) (time.Duration, error) {
		calls++
		return 0, errors.New("boom")
	})
	if err == nil || calls != 1 {
		t.Errorf("err = %v after %d calls", err, calls)
	}
}

// TestComparerIgnoresDurations: a page's own render time (Gitea's footer)
// isn't a difference.
func TestComparerIgnoresDurations(t *testing.T) {
	page := func(ms string) *httpx.Exchange {
		return &httpx.Exchange{Response: &http.Response{StatusCode: 200},
			Body: []byte("<html><body><p>Pull requests</p><footer>Page: <strong>12ms</strong> Template: <strong>" + ms + "</strong></footer></body></html>")}
	}
	c := inject.NewComparer(page("0ms"), page("0ms"))
	if !c.Same(page("0ms"), page("1ms")) || !c.Same(page("3ms"), page("1.5s")) {
		t.Error("render times differed")
	}
	other := &httpx.Exchange{Response: &http.Response{StatusCode: 200}, Body: []byte("<html><body><p>No results</p><footer>Page: <strong>12ms</strong></footer></body></html>")}
	if c.Same(page("0ms"), other) {
		t.Error("a different page was the same")
	}
}

// TestComparerChangingSection: a shop's item page with four of forty
// products at random and a viewer count on every load (xenon's goods
// store): another load is the same page; an item not found isn't,
// whatever the section shows. Thirty draws, seeded.
func TestComparerChangingSection(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // a page that differs, not a secret
	names := []string{"Argon", "Krypton", "Radon", "Neon", "Helium", "Xenon", "Oganesson", "Nitrogen"}
	kinds := []string{"Lamp", "Canister", "Sampler", "Detector", "Kit", "Tube", "Sensor", "Bulb", "Valve", "Gauge"}
	page := func(item string) *httpx.Exchange {
		var b strings.Builder
		b.WriteString("<html><body><h1>Item</h1>" + item + `<section class="also-viewed"><h3>Customers also viewed</h3><ul>`)
		for _, n := range rng.Perm(40)[:4] {
			fmt.Fprintf(&b, `<li><a href="/goods/item?id=%d">%s %s</a> <span class="price">$%d.%02d</span></li>`,
				n+1, names[n%len(names)], kinds[(n/len(names)+n)%len(kinds)], 5+n*3, (n*37)%100)
		}
		fmt.Fprintf(&b, `</ul><p class="viewing">%d people are viewing this now</p></section><footer>Shop</footer></body></html>`, 2+rng.IntN(60))
		return ex(200, b.String())
	}
	found := `<div class="item"><h2>Radon Lamp</h2><p>Price: $11.74</p></div>`
	missing := `<p class="not-found">No item matches that ID.</p>`
	for range 30 {
		c := inject.NewComparer(page(found), page(found))
		if !c.Same(page(found), page(found)) {
			t.Fatal("other products in the section made a difference")
		}
		if c.Same(page(found), page(missing)) {
			t.Fatal("an item not found was the same page")
		}
	}
	c := inject.NewComparer(page(found), page(found))
	if c.Same(page(found), ex(200, "<html><body><h1>Error</h1></body></html>")) {
		t.Error("an error page was the same page")
	}
}

// TestComparerLearn: two loads that happen to agree on part of what
// varies (the same viewer count, one in 59 on xenon's store) leave it
// looking fixed, and a third load looks changed; learning from a third
// baseline fixes that, and a changed page still differs.
func TestComparerLearn(t *testing.T) {
	page := func(items string, viewers int, item string) *httpx.Exchange {
		return ex(200, `<html><body><h1>Item</h1>`+item+`<section class="also-viewed"><h3>Customers also viewed</h3><ul>`+items+
			fmt.Sprintf(`</ul><p class="viewing">%d people are viewing this now</p></section><footer>Shop</footer></body></html>`, viewers))
	}
	li := func(n int) string {
		return fmt.Sprintf(`<li><a href="/goods/item?id=%d">Product %d</a> <span class="price">$%d.00</span></li>`, n, n, n)
	}
	found := `<div class="item"><h2>Radon Lamp</h2></div>`
	a := page(li(1)+li(2)+li(3)+li(4), 61, found)
	b := page(li(5)+li(6)+li(7)+li(8), 61, found)
	c := page(li(9)+li(10)+li(11)+li(12), 44, found)
	next := page(li(13)+li(14)+li(15)+li(16), 17, found)
	if inject.NewComparer(a, b).Same(next, a) {
		t.Fatal("expected the coincidence to show without a third baseline")
	}
	cmp := inject.NewComparer(a, b).Learn(a, c)
	if !cmp.Same(next, a) || !cmp.Same(b, c) {
		t.Fatal("another load of the page wasn't the same page")
	}
	if cmp.Same(page(li(1)+li(2)+li(3)+li(4), 61, `<p class="not-found">No item matches that ID.</p>`), a) {
		t.Fatal("an item not found was the same page")
	}
}

// TestComparerSanitizedReflections: a value echoed with its quotes written
// as PHP's htmlspecialchars does, dropped, or backslashed (Cacti's filter,
// CVE-2023-39361) is stripped like the value itself; Unix times near now
// and long hex tokens (a CSRF token only some answers show) vary freely.
func TestComparerSanitizedReflections(t *testing.T) {
	page := func(s string) *httpx.Exchange { return ex(200, "<html>\n<p>Graphs</p>\n"+s+"\n</html>") }
	c := inject.NewComparer(page("<p>Filter</p>"), page("<p>Filter</p>"))
	v := `x" AND "1"="1`
	for _, echo := range []string{`x&quot; AND &quot;1&quot;=&quot;1`, `x AND 1=1`, `x\" AND \"1\"=\"1`, `x&#039;`} {
		in := v
		if echo == `x&#039;` {
			in = "x'"
		}
		if !c.Same(page("<p>Filter "+echo+"</p>"), page("<p>Filter </p>"), in) {
			t.Errorf("echo %q of %q was not stripped", echo, in)
		}
	}
	now := strconv.FormatInt(time.Now().Unix(), 10)
	later := strconv.FormatInt(time.Now().Unix()+5, 10)
	if !c.Same(page("<script>start="+now+"</script>"), page("<script>start="+later+"</script>")) {
		t.Error("Unix times near now differed")
	}
	if c.Same(page("<p>id 1000000000</p>"), page("<p>id 1000000005</p>")) {
		t.Error("an old Unix-like number was masked")
	}
	tok := func(h string) *httpx.Exchange { return page("<script>var csrf='sid:" + h + "';</script>") }
	if !c.Same(tok("cfb5caedbcfe58c29925e3c070eb6dc481709e4c"), tok("f83d0d9467d16c29e5f6e7641c51228be8b3ea2f")) {
		t.Error("hex tokens differed")
	}
	if c.Same(page("<p>No Graphs Found</p>"), page("<p>All 1 Graphs</p>")) {
		t.Error("a different result was the same")
	}
}

// TestComparerTwiceEncoded: a value echoed in a return URL, encoded twice
// with lower-case hex (Gitea's sign-in link), is stripped like its other
// echoes: two values that find nothing give the same page.
func TestComparerTwiceEncoded(t *testing.T) {
	page := func(q string) *httpx.Exchange {
		twice := strings.NewReplacer("%2A", "%252A", "%28", "%2528", "%29", "%2529", "%3D", "%253D", "%21", "%2521").
			Replace(url.QueryEscape(q))
		return ex(200, `<html><body><a href="/user/login?redirect_to=%2fu%3fq%3d`+twice+`">Sign in</a>`+
			`<input name="q" value="`+q+`"><p>No repositories</p></body></html>`)
	}
	c := inject.NewComparer(page("ywabcdefgh"), page("ywabcdefgh"))
	if !c.Same(page("e*"), page("ywqwertyui"), "e*", "ywqwertyui") || !c.Same(page("e*)(!(objectClass=*)"), page("e*"), "e*)(!(objectClass=*)", "e*") {
		t.Error("values echoed twice encoded made the pages differ")
	}
}

// TestComparerRailsEscaping: a value with both quotes, echoed as Rails's
// ERB escapes it (&#39; and &quot;), is stripped like its other echoes.
func TestComparerRailsEscaping(t *testing.T) {
	page := func(v string) *httpx.Exchange {
		e := strings.NewReplacer("'", "&#39;", `"`, "&quot;").Replace(v)
		return ex(200, `<html><head><title>`+e+` - Redmine</title></head><body><h2>`+e+`</h2><input value="`+e+`"></body></html>`)
	}
	s, b := `yw'yw"yw`, `yw''yw""yw`
	c := inject.NewComparer(page(b), page(b), s, b)
	if !c.Same(page(s), page(b), s, b) {
		t.Error("a value Rails escaped made the pages differ")
	}
}

// TestDiffLines: the lines a comparison saw differ, from the whole
// answers, with the payloads and their echoes out of them.
func TestDiffLines(t *testing.T) {
	long := strings.Repeat("<p>Shared content.</p>\n", 400) // past an evidence body's limit
	a := ex(200, long+"<h1>Results</h1><p>3 books found</p><p>yw'1</p>")
	b := ex(200, long+"<h1>Results</h1><p>No books found</p><p>yw'2</p>")
	got := inject.DiffLines(a, b, "yw'1", "yw'2")
	if strings.Join(got, "|") != "- 3 books found</p|+ No books found</p" {
		t.Errorf("diff: %q", got)
	}
}
