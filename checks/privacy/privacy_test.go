package privacy

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

func found(ps []piece, s string) (piece, bool) {
	var best piece
	ok := false
	for _, p := range ps {
		if strings.Contains(p.text, s) && (!ok || len(p.how) > len(best.how)) {
			best, ok = p, true
		}
	}
	return best, ok
}

func TestDecode(t *testing.T) {
	gz := func(s string) []byte {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		_, _ = w.Write([]byte(s))
		_ = w.Close()
		return b.Bytes()
	}
	zl := func(s string) []byte {
		var b bytes.Buffer
		w := zlib.NewWriter(&b)
		_, _ = w.Write([]byte(s))
		_ = w.Close()
		return b.Bytes()
	}
	b64 := base64.StdEncoding.EncodeToString
	tests := []struct {
		name    string
		url     string
		headers map[string]string
		body    []byte
		want    string
		how     string
	}{
		{"GA4 page URL", "https://region1.google-analytics.com/g/collect?v=2&tid=G-X&dl=" +
			url.QueryEscape("https://example.com/reset?token=ywtok123456"), nil, nil, "ywtok123456", "parameter dl → URL /reset → parameter token"},
		{"gzip JSON", "https://us.i.posthog.com/s/", nil, gz(`[{"properties":{"$snapshot_data":[{"data":{"text":"ywgzip1234@example.com"}}]}}]`),
			"ywgzip1234@example.com", "gzip → JSON [].properties.$snapshot_data[].data.text"},
		{"zlib after an envelope header", "https://o1.ingest.sentry.io/api/1/envelope/", nil,
			append([]byte("{\"event_id\":\"1\"}\n{\"type\":\"replay_recording\"}\n"), zl(`{"text":"ywzlibvalue99"}`)...), "ywzlibvalue99", "zlib → JSON text"},
		{"Mixpanel base64 data", "https://api-js.mixpanel.com/track/", nil,
			[]byte("data=" + url.QueryEscape(b64([]byte(`{"event":"x","properties":{"email":"ywmix12345@example.com"}}`)))),
			"ywmix12345@example.com", "base64 → JSON properties.email"},
		{"lz-string", "https://app.posthog.com/e/?compression=lz64", nil,
			[]byte("data=" + url.QueryEscape("NobwRApgbhB2AuYBcYAkAHAhgc2gSwgHcwAaMdAJwHt0IL4CBnZcCAW0zwBtkwBPQlwBejeBTyxsAAQgAPTG3RcIAOgDGVNqTCxeAS4MACAD+wA9xoAmEMAF9bAXSA==")),
			"ywlzstring@example.com", "lz-string → JSON [].properties.email"},
		{"Referer", "https://cdn.example.net/pixel.gif", map[string]string{"Referer": "https://site.example/invite?code=ywref12345678"}, nil,
			"ywref12345678", "parameter code"},
	}
	for _, tt := range tests {
		p, ok := found(pieces(tt.url, tt.headers, tt.body), tt.want)
		if !ok {
			t.Errorf("%s: not found", tt.name)
			continue
		}
		if how := strings.Join(p.how, " → "); !strings.HasSuffix(how, tt.how) {
			t.Errorf("%s: found by %q, want %q", tt.name, how, tt.how)
		}
	}
	if out, ok := lzBase64("not lz-string at all!"); ok {
		t.Errorf("lz-string: %q", out)
	}
}

func TestPlant(t *testing.T) {
	tests := []struct {
		f    field
		want kind
	}{
		{field{Type: "password", Name: "pw"}, kindPassword},
		{field{Type: "text", Name: "password", Autocomplete: "current-password"}, kindPassword},
		{field{Type: "text", Name: "cardnumber", Autocomplete: "cc-number"}, kindCard},
		{field{Type: "text", Name: "ssn", Label: "Social Security number"}, kindGovID},
		{field{Type: "email", Name: "contact"}, kindEmail},
		{field{Type: "tel", Name: "mobile"}, kindPhone},
		{field{Type: "text", Name: "first_name"}, kindName},
		{field{Type: "text", Name: "x", Label: "Current medications"}, kindHealth},
		{field{Type: "text", Name: "dob", Label: "Date of birth"}, kindBirth},
		{field{Type: "text", Name: "username"}, kindUsername},
		{field{Type: "text", Name: "street", Autocomplete: "street-address"}, kindAddress},
		{field{Type: "text", Name: "iban"}, kindBank},
		{field{Type: "text", Name: "company_name"}, kindText},
		{field{Tag: "textarea", Type: "textarea", Name: "comments"}, kindText},
	}
	for _, tt := range tests {
		text, v, ok := plant(tt.f)
		if !ok || v.kind != tt.want || text == "" {
			t.Errorf("%+v: %v %q %v, want %v", tt.f, v.kind, text, ok, tt.want)
		}
	}
	for _, f := range []field{{Type: "hidden", Name: "csrf"}, {Type: "search", Name: "q"}, {Type: "text", Name: "q"},
		{Type: "checkbox", Name: "agree"}, {Type: "text", Name: "cvv"}, {Tag: "select", Type: "select", Name: "country"}} {
		if _, v, ok := plant(f); ok {
			t.Errorf("%+v: planted %v", f, v.kind)
		}
	}
	_, card, _ := plant(field{Type: "text", Autocomplete: "cc-number"})
	if c := card.text; luhn(c[:len(c)-1]) != c || !strings.HasPrefix(c, "400000") {
		t.Errorf("card %s", c)
	}
}

func TestIdentify(t *testing.T) {
	tests := map[string]string{
		"https://region1.google-analytics.com/g/collect?v=2": "Google Analytics",
		"https://o4504.ingest.us.sentry.io/api/45/envelope/": "Sentry",
		"https://api-js.mixpanel.com/track/":                 "Mixpanel",
		"https://www.facebook.com/tr?id=1&ev=PageView":       "Meta Pixel",
		"https://browser-intake-datadoghq.com/api/v2/rum":    "Datadog",
		// Proxied through the site.
		"https://www.example.com/g/collect?v=2&tid=G-ABC":         "Google Analytics",
		"https://www.example.com/api/12/envelope/?sentry_key=abc": "Sentry",
		"https://www.example.com/rum?ddforward=%2Fapi%2Fv2%2Frum": "Datadog",
		"https://metrics.example.com/tr?id=1&ev=Lead&ud[em]=abc":  "Meta Pixel",
		"https://www.example.com/v1/t":                            "Segment",
	}
	for raw, want := range tests {
		u, _ := url.Parse(raw)
		if v, ok, _ := identify(u); !ok || v.name != want {
			t.Errorf("%s: %q %v, want %q", raw, v.name, ok, want)
		}
	}
	for _, raw := range []string{"https://www.example.com/collect", "https://www.example.com/api/12/envelope/",
		"https://www.example.com/tr", "https://notgoogle-analytics.com/x"} {
		u, _ := url.Parse(raw)
		if v, ok, _ := identify(u); ok {
			t.Errorf("%s: %s", raw, v.name)
		}
	}
}

func TestValueForms(t *testing.T) {
	v := newValue(kindPhone, "phone", "(202) 555-0123", false)
	want := map[string]bool{"(202) 555-0123": false, "2025550123": false, "+12025550123": false, sha("12025550123"): true}
	for s, hashed := range want {
		ok := false
		for _, f := range v.forms {
			if f.s == s && f.hashed == hashed {
				ok = true
			}
		}
		if !ok {
			t.Errorf("phone: no form %q", s)
		}
	}
	e := newValue(kindEmail, "email", "YwAbc@Example.com", false)
	if !strings.Contains(fmt.Sprint(e.forms), sha("ywabc@example.com")) {
		t.Error("email: no normalized SHA-256")
	}
	if s := newValue(kindSession, "s", "abcdefghijkl0123", true); strings.Contains(fmt.Sprint(s.forms), "true") {
		t.Error("real secrets: hashed forms")
	}
}

// page is a form whose script sends what is typed to another host
// (localhost, where the page is 127.0.0.1) as it changes: in JSON, and
// hashed in a pixel. The safe twin sends only the fields' names.
const page = `<!doctype html><html><body><form>
<input type="email" name="email"> <input name="ssn" placeholder="Social Security number">
<input type="password" name="password"></form>
<script>
const sink = "http://localhost:" + location.port;
const safe = location.pathname.startsWith("/safe");
document.querySelectorAll("input").forEach((el) => el.addEventListener("change", async () => {
  navigator.sendBeacon(sink + "/collect", JSON.stringify({event: "change", field: el.name, value: safe ? undefined : el.value}));
  if (!safe && el.name === "email") {
    const h = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(el.value.trim().toLowerCase()));
    new Image().src = sink + "/tr?id=1&ev=Lead&ud[em]=" + Array.from(new Uint8Array(h)).map((b) => b.toString(16).padStart(2, "0")).join("");
  }
}));
</script></body></html>`

func TestCheck(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a browser")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body><a href="/signup">Sign up</a> <a href="/safe/signup">Sign up (safe)</a>`+
			`<a href="/welcome?token=Yw7aQ2bX9kLm4Np8Rt">Welcome</a></body></html>`)
	})
	mux.HandleFunc("/signup", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, page) })
	mux.HandleFunc("/safe/signup", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, page) })
	// A page view sent with the page's URL, token included.
	mux.HandleFunc("/welcome", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<html><body>Welcome<script>new Image().src = "http://localhost:" + location.port + "/pv?u=" + encodeURIComponent(location.href);</script></body></html>`)
	})
	held := map[string]bool{}
	mux.HandleFunc("/pv", func(w http.ResponseWriter, r *http.Request) { held[r.URL.Query().Get("u")] = true })
	mux.HandleFunc("/collect", func(w http.ResponseWriter, _ *http.Request) {})
	mux.HandleFunc("/tr", func(w http.ResponseWriter, _ *http.Request) {})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	rep := enginetest.Run(t, srv.URL+"/", engine.Safe, recon.Root{}, discovery.Crawl{MaxPages: 10, MaxDepth: 2}, Check{})
	for _, c := range rep.Checks {
		for _, n := range c.Notes {
			if strings.Contains(n, "needs Chrome") {
				t.Skip(n)
			}
		}
	}
	got := map[string]bool{}
	for _, f := range rep.Findings {
		u, _ := url.Parse(f.Location.URL)
		got[u.Path+" "+f.RuleID+" "+f.Evidence.Data["field"]] = true
	}
	want := map[string]bool{
		"/signup " + rulePII + " email":                   true,
		"/signup " + ruleSensitive + " ssn":               true,
		"/signup " + ruleCredential + " password":         true,
		"/welcome " + ruleSecret + " URL parameter token": true,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
	hashed := false
	for _, o := range rep.Observations {
		if o.Kind == "privacy.hashed-identifier" && o.Subject == "Meta Pixel" && o.Data["field"] == "email" {
			hashed = true
		}
	}
	if !hashed {
		t.Error("no hashed email observed")
	}
	if len(held) > 0 {
		t.Errorf("the token's page view reached the server: %v", held)
	}
}

// consentPage loads its tracker only once a cookie says the visitor
// agreed, as the page loads: accepting the banner alone sends nothing.
const consentPage = `<html><body><form><label>Email <input name="email" type="email"></label></form>
<div id="b" class="cookie-banner" style="position:fixed;bottom:0;display:none">We use cookies. <button id="no">Reject all</button> %s</div>
<script>
const tracker = "http://localhost:" + location.port;
if (document.cookie.includes("agreed=1")) {
  document.querySelector("input").addEventListener("change", e => navigator.sendBeacon(tracker + "/collect", e.target.value));
  new Image().src = tracker + "/pv?u=" + encodeURIComponent(location.href);
} else setTimeout(() => { document.getElementById("b").style.display = "block"; }, 300);
const close = v => () => { document.cookie = "agreed=" + v + "; path=/"; document.getElementById("b").remove(); };
document.getElementById("no").onclick = close(0);
if (document.getElementById("yes")) document.getElementById("yes").onclick = close(1);
</script></body></html>`

// A tracker behind a cookie banner is tested once the banner is accepted,
// and a token in the page's URL is held from it; a banner that can't be
// accepted is noted.
func TestConsent(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a browser")
	}
	for _, tt := range []struct{ name, button, value string }{
		{"accepted", `<button id="yes">Accept all</button>`, "accepted"},
		{"no way to accept", `<button>Cookie settings</button>`, "not accepted"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var reached atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/pv" {
					reached.Add(1)
				}
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprintf(w, consentPage, tt.button)
			}))
			t.Cleanup(srv.Close)
			rep := enginetest.Run(t, srv.URL+"/join?token=Yw7aQ2bX9kLm4Np8Rt", engine.Safe, recon.Root{}, Check{})
			notes := ""
			for _, c := range rep.Checks {
				notes += strings.Join(c.Notes, "\n")
			}
			if strings.Contains(notes, "needs Chrome") {
				t.Skip(notes)
			}
			var got []string
			for _, f := range rep.Findings {
				got = append(got, f.RuleID)
			}
			slices.Sort(got)
			value := ""
			for _, o := range rep.Observations {
				if o.Kind == "privacy.consent" {
					value = o.Value
				}
			}
			want := []string{rulePII, ruleSecret}
			if tt.value != "accepted" {
				want = nil
			}
			if !slices.Equal(got, want) || value != tt.value || strings.Contains(notes, "couldn't be accepted") != (tt.value != "accepted") {
				t.Errorf("findings %v, want %v; banner %q, want %q; notes %q", got, want, value, tt.value, notes)
			}
			if reached.Load() > 0 {
				t.Error("the token's page view reached the tracker")
			}
		})
	}
}
