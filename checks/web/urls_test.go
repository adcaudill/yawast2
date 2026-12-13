package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func TestURLs(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "JSESSIONID", Value: "4F1C0D2E9A8B7C6D5E4F3A2B1C0D9E8F"}) //nolint:gosec // a test app
		page(`
			<a href="/shop;jsessionid=4F1C0D2E9A8B7C6D5E4F3A2B1C0D9E8F">shop (session cookie)</a>
			<a href="/cart?PHPSESSID=k3j4h5g6f7d8s9a0q1w2e3r4t5">cart (session parameter)</a>
			<a href="/app/(S(lit3py55t21z5v55vlm25s55))/default.aspx">cookieless</a>
			<a href="/profile?api_key=Zx81kQp2Lm93Rt45Vb67">api key</a>
			<a href="/confirm?token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc">jwt</a>
			<a href="/logout?_token=Qw3rTy8uIoPa5sDf7gHj9kLz">logout</a>
			<a href="/invite?email=alice@corp-mail.net">invite</a>
			<a href="/go">redirects with a token</a>
			<a href="/auto?user=bob&pass=hunter22">auto sign-in</a>
			<a href="/reset?reset_password=1&show_password=true">not passwords</a>
			<a href="/list?sid=12&page=2&token=short">not secrets</a>
			<a href="/verify?token=9f8e7d6c5b4a39281706">a single-use token</a>
			<a href="/x?email=probe@example.com">a probe's address</a>
			<script src="https://maps.example-cdn.net/js?key=AIzaSyDdI0hCZtE6vySjMm-WEfRq3CPzqKqqsHI&api_key=Zx81kQp2Lm93Rt45Vb67"></script>
			<form action="/login" method="get"><input name="u"><input type="password" name="pw"></form>
			<form action="/signin"><input name="u"><input type="password" name="secret"></form>
			<form><input name="u"><input type="password" name="spa"></form>
			<form action="/ok" method="post"><input name="u"><input type="password" name="pw2"></form>
		`)(w, nil)
	})
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/done?access_token=a1b2c3d4e5f6g7h8i9j0k1l2", http.StatusFound)
	})
	mux.Handle("/", page("<p>ok</p>"))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	rep := enginetest.Run(t, srv.URL+"/?ref=Zx81kQp2Lm93Rt45Vb67AAAA&token=given1234567890abcd", engine.Safe,
		recon.Root{}, discovery.Crawl{MaxPages: 30, MaxDepth: 2}, URLs{})

	got := map[string][]string{}
	for _, f := range rep.Findings {
		u, _ := url.Parse(f.Location.URL)
		got[f.RuleID] = append(got[f.RuleID], u.Path+" "+f.Location.Parameter+" "+f.Evidence.Data["kind"]+" "+f.Confidence.String())
	}
	for _, v := range got {
		slices.Sort(v)
	}
	want := map[string][]string{
		ruleSessionURL: {
			"/app/default.aspx (S(…)) ASP.NET cookieless session certain",
			"/cart PHPSESSID session ID firm",
			"/shop jsessionid session cookie certain",
		},
		rulePasswordURL: {
			"/auto pass password firm",
			"/login pw  certain",
			"/signin secret  firm",
		},
		ruleSensitiveURL: {
			"/confirm token JSON Web Token certain",
			"/done access_token token or key firm",
			"/invite email email address firm",
			"/logout _token CSRF token firm",
			"/profile api_key token or key firm",
		},
	}
	for _, rule := range []string{ruleSessionURL, rulePasswordURL, ruleSensitiveURL} {
		if fmt.Sprint(got[rule]) != fmt.Sprint(want[rule]) {
			t.Errorf("%s:\n got %q\nwant %q", rule, got[rule], want[rule])
		}
	}
	for _, f := range rep.Findings {
		if strings.Contains(f.Location.URL, "4F1C0D2E") || strings.Contains(f.Location.URL, "lit3py") {
			t.Errorf("session ID in the location: %s", f.Location.URL)
		}
		if v := f.Evidence.Data["value"]; strings.Contains(v, "Zx81kQp2Lm") {
			t.Errorf("value not masked: %s", v)
		}
	}
}
