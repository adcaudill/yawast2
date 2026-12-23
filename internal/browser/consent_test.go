package browser

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

const fixedBox = `style="position:fixed;bottom:0;left:0;right:0;background:#eee;padding:10px"`

// TestAcceptCookies: banners as sites draw them, and boxes that only look
// like one. A pressed button names itself in the title, and closes its box.
func TestAcceptCookies(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a browser")
	}
	box := func(attrs, text string, buttons ...string) string {
		s := `<div ` + attrs + `><p>` + text + `</p>`
		for _, b := range buttons {
			s += `<button>` + b + `</button> `
		}
		return s + `</div>`
	}
	tests := []struct {
		name, body, pressed string
		shown               bool
		tool                string
	}{
		{"OneTrust", `<div id="onetrust-banner-sdk" ` + fixedBox + `>We use cookies.<button id="onetrust-pc-btn-handler">Settings</button>` +
			`<button id="onetrust-reject-all-handler">Reject All</button><button id="onetrust-accept-btn-handler">Accept All Cookies</button></div>`,
			"Accept All Cookies", true, "OneTrust"},
		{"in a shadow root", `<div id="usercentrics-root"></div><script>
			document.getElementById('usercentrics-root').attachShadow({mode: 'open'}).innerHTML =
			'<div ` + "style=position:fixed;bottom:0" + `>We use cookies<button data-testid="uc-deny-all-button">Deny</button><button data-testid="uc-accept-all-button">Accept All</button></div>';</script>`,
			"Accept All", true, "Usercentrics"},
		{"a site's own, fixed", box(fixedBox, "This site uses cookies to measure traffic.", "Reject all", "Manage choices", "Accept"), "Accept", true, ""},
		{"accept all before accept", box(`role="dialog" aria-label="Privacy"`, "We and our partners use cookies.", "Accept selected", "Accept necessary only", "Allow", "Accept all"),
			"Accept all", true, ""},
		{"German", box(`class="cookie-hinweis" `+fixedBox, "Wir verwenden Cookies.", "Nur notwendige akzeptieren", "Einstellungen", "Alle akzeptieren"), "Alle akzeptieren", true, ""},
		{"French", box(fixedBox, "Ce site utilise des cookies.", "Continuer sans accepter", "Paramétrer", "Tout accepter"), "Tout accepter", true, ""},
		{"Spanish", box(`id="cookies-banner"`, "Usamos cookies propias y de terceros.", "Configurar", "Rechazar todas", "Permitir selección", "Aceptar"), "Aceptar", true, ""},
		{"a notice to dismiss", box(`class="cookie-notice" `+fixedBox, "By using this site you accept cookies.", "Got it!"), "Got it!", true, ""},
		{"drawn late", `<script>setTimeout(() => { document.body.insertAdjacentHTML('beforeend', '<div class="cookie-bar">We use cookies <button>Allow all</button></div>'); wire(); }, 700)</script>`,
			"Allow all", true, ""},

		{"only refusals and settings", box(`class="cookie-banner" `+fixedBox, "We use cookies.", "Reject all", "Cookie settings", "Cookie consent"), "", true, ""},
		{"another site's frame", `<iframe id="sp_message_iframe_1" src="about:blank" title="SP Consent Message" width="400" height="200"></iframe>`, "", true, "Sourcepoint"},
		{"links to another page", `<div class="cookie-banner" ` + fixedBox + `>We use cookies. <a href="/cookies">I accept the terms</a></div>`, "", true, ""},
		{"a form to fill in", `<div role="dialog">Sign up. See our cookie policy.<input type="email" name="email"><button>Accept and join</button></div>`, "", false, ""},
		{"a treatment consent form", `<div class="consent-form" role="dialog">I consent to the treatment described.<button>I agree</button></div>`, "", false, ""},
		{"a page about cookies", `<main><h1>How cookies work</h1><p>Cookies are small files.</p><button>Accept</button></main>`, "", false, ""},
		{"a page that sells cookie tools", `<div class="cookie-solution-card"><h2>Cookie banners made easy</h2><button>Start for free</button></div>`, "", false, ""},
		{"nothing", `<h1>Hello</h1><button>Accept</button>`, "", false, ""},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		for _, tt := range tests {
			if r.URL.Query().Get("t") == tt.name {
				fmt.Fprint(w, `<html><head><title></title><script>
function wire() {
  const all = r => { for (const b of r.querySelectorAll('button, a')) b.onclick = e => { e.preventDefault(); document.title += '[' + b.textContent + ']'; b.parentElement.remove(); };
    for (const e of r.querySelectorAll('*')) if (e.shadowRoot) all(e.shadowRoot); };
  all(document);
}
addEventListener('load', wire);</script></head><body>`+tt.body+`</body></html>`)
			}
		}
	}))
	defer srv.Close()
	pool := NewPool(Config{})
	defer pool.Close()
	if !pool.Available() {
		t.Skip("no browser")
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			tab, err := pool.NewIsolatedTab(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tab.Close()
			tab.SetQuiet(100e6)
			if err := tab.Navigate(ctx, srv.URL+"/?t="+url.QueryEscape(tt.name)); err != nil {
				t.Fatal(err)
			}
			c := tab.AcceptCookies(ctx, true)
			title, _ := Evaluate[string](tab, "document.title")
			want := ""
			if tt.pressed != "" {
				want = "[" + tt.pressed + "]"
			}
			if title != want || c.Button != tt.pressed || c.Accepted != (tt.pressed != "") || c.Shown != tt.shown || c.Tool != tt.tool {
				t.Errorf("pressed %q, got %+v; want %q, shown %v, tool %q", title, c, tt.pressed, tt.shown, tt.tool)
			}
		})
	}
}
