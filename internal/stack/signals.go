package stack

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/errmsg"
	"github.com/adcaudill/yawast2/internal/httpx"
)

// edges are CDNs and proxies whose presence means the Server header (and
// what it implies about the OS) describes the edge, not the origin.
var edges = []struct {
	name  string
	match func(h http.Header) string
}{
	{"cloudflare", func(h http.Header) string {
		if strings.EqualFold(h.Get("Server"), "cloudflare") || h.Get("CF-RAY") != "" {
			return "Cloudflare headers"
		}
		return ""
	}},
	{"akamai", func(h http.Header) string {
		if strings.HasPrefix(h.Get("Server"), "Akamai") {
			return "Server: " + h.Get("Server")
		}
		return ""
	}},
	{"cloudfront", func(h http.Header) string { return present(h, "X-Amz-Cf-Id") }},
	{"fastly", func(h http.Header) string { return present(h, "X-Fastly-Request-ID") }},
	{"azure-front-door", func(h http.Header) string { return present(h, "X-Azure-Ref") }},
	{"incapsula", func(h http.Header) string { return present(h, "X-Iinfo") }},
	{"sucuri", func(h http.Header) string { return present(h, "X-Sucuri-ID") }},
	{"varnish", func(h http.Header) string {
		if h.Get("X-Varnish") != "" || strings.Contains(strings.ToLower(h.Get("Via")), "varnish") {
			return "Varnish headers"
		}
		return ""
	}},
}

func present(h http.Header, name string) string {
	if h.Get(name) != "" {
		return name + " header"
	}
	return ""
}

// serverProducts maps Server header tokens to a server, the language it
// implies, and the OS it implies (only at the origin).
var serverProducts = []struct {
	token, server, language, os string
}{
	{"microsoft-iis", "iis", "", "windows"},
	{"apache-coyote", "tomcat", "java", ""},
	{"apache tomcat", "tomcat", "java", ""},
	{"jetty", "jetty", "java", ""},
	{"apache", "apache", "", ""},
	{"nginx", "nginx", "", ""},
	{"openresty", "nginx", "", ""},
	{"litespeed", "litespeed", "", ""},
	{"caddy", "caddy", "", ""},
	{"gunicorn", "gunicorn", "python", ""},
	{"werkzeug", "werkzeug", "python", ""},
	{"uvicorn", "uvicorn", "python", ""},
	{"kestrel", "kestrel", "aspnet", ""},
	{"puma", "puma", "ruby", ""},
	{"webrick", "webrick", "ruby", ""},
	{"phusion passenger", "passenger", "", ""},
}

var unixMarker = regexp.MustCompile(`(?i)\(unix\)|ubuntu|debian|centos|red ?hat|fedora|rocky|alma|amazon linux|suse|alpine|freebsd|\bel\d\b|deb\d+u\d+`)

// cookieSignals map session cookie names to the technology they reveal.
var cookieSignals = []struct {
	prefix, dim, name string
	c                 Confidence
}{
	{"PHPSESSID", Language, "php", Certain},
	{"laravel_session", Framework, "laravel", Certain},
	{"ASP.NET_SessionId", Language, "aspnet", Certain},
	{".ASPXAUTH", Language, "aspnet", Certain},
	{".AspNetCore.", Language, "aspnet", Certain},
	{"ASPSESSIONID", Language, "asp", Certain},
	{"JSESSIONID", Language, "java", Certain},
	{"CFID", Language, "cfml", Certain},
	{"CFTOKEN", Language, "cfml", Certain},
	{"connect.sid", Language, "node", Certain},
	{"_rails_session", Framework, "rails", Certain},
	{"wordpress_", Framework, "wordpress", Certain},
	{"wp-settings-", Framework, "wordpress", Certain},
	{"csrftoken", Framework, "django", Firm},
	{"django_language", Framework, "django", Certain},
	{"i_like_gitea", Framework, "gitea", Certain},
	{"i_like_gogs", Framework, "gogs", Certain},
	{"_redmine_session", Framework, "rails", Certain},
	{"_gitlab_session", Framework, "rails", Certain},
	{"rack.session", Language, "ruby", Certain},
	{"directus_", Framework, "directus", Certain},
	{"ci_session", Framework, "codeigniter", Certain},
	{"CAKEPHP", Framework, "cakephp", Certain},
	{"YII_CSRF_TOKEN", Framework, "yii", Certain},
	{"CGISESSID", Language, "perl", Certain},
	{"mojolicious", Language, "perl", Certain},
	{"koa.sess", Language, "node", Certain},
}

// drupalSession is Drupal's session cookie: SESS (or SSESS, over TLS) and
// 32 hex digits.
var drupalSession = regexp.MustCompile(`^S?SESS[0-9a-f]{32}$`)

// frameworkLanguage gives the language a framework runs on.
var frameworkLanguage = map[string]string{
	"wordpress": "php", "drupal": "php", "joomla": "php", "laravel": "php", "magento": "php",
	"rails": "ruby", "django": "python", "flask": "python", "express": "node", "next.js": "node",
	"spring": "java", "struts": "java", "aspnet-mvc": "aspnet",
	"jenkins": "java", "jira": "java", "confluence": "java", "kibana": "node", "nuxt": "node", "typo3": "php", "ghost": "node",
	"gitea": "go", "gogs": "go", "directus": "node", "codeigniter": "php", "cakephp": "php", "yii": "php",
	"symfony": "php",
}

// extensionLanguages map page extensions (of HTML responses, so a script
// that ran) to the languages that serve them.
var extensionLanguages = map[string][]string{
	".php": {"php"}, ".php3": {"php"}, ".php4": {"php"}, ".php5": {"php"}, ".phtml": {"php"},
	".aspx": {"aspnet"}, ".ashx": {"aspnet"}, ".asmx": {"aspnet"}, ".axd": {"aspnet"},
	".asp": {"asp", "aspnet"},
	".jsp": {"java"}, ".jspx": {"java"}, ".do": {"java"}, ".action": {"java"},
	".cfm": {"cfml"}, ".cfml": {"cfml"},
	".pl": {"perl"}, ".cgi": {"perl", "python", "ruby"},
	".py": {"python"}, ".rb": {"ruby"},
}

// ExtensionLanguages returns the languages that serve pages with path's
// extension, or nil for extensions no language owns (.html, .txt, ...).
func ExtensionLanguages(p string) []string {
	return extensionLanguages[strings.ToLower(path.Ext(p))]
}

var (
	generatorRe = regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)`)
	viewState   = []byte(`name="__VIEWSTATE"`)
	railsCSRF   = regexp.MustCompile(`(?i)<meta[^>]+name=["']csrf-param["'][^>]+content=["']authenticity_token`)
	wpContent   = regexp.MustCompile(`/wp-(?:content|includes)/`)
	nextData    = []byte(`id="__NEXT_DATA__"`)
	// nextFlight is the App Router's inline Flight data (React Server
	// Components).
	nextFlight = []byte(`self.__next_f.push`)
)

// NextAppRouter reports whether a response is a Next.js App Router page:
// the router's Vary header, or its inline Flight data.
func NextAppRouter(ex *httpx.Exchange) bool {
	if ex == nil || ex.Response == nil {
		return false
	}
	for _, v := range ex.Response.Header.Values("Vary") {
		if strings.Contains(strings.ToLower(v), "next-router-state-tree") {
			return true
		}
	}
	return bytes.Contains(ex.Body, nextFlight)
}

// FromExchange adds what one response reveals.
func (p *Profile) FromExchange(ex *httpx.Exchange) {
	if ex == nil || ex.Response == nil {
		return
	}
	h := ex.Response.Header
	u := ex.Request.URL.String()
	ev := func(s string) Evidence { return Evidence{Signal: s, URL: u} }

	behindEdge := false
	for _, e := range edges {
		if s := e.match(h); s != "" {
			p.Add(Edge, e.name, Certain, ev(s))
			behindEdge = true
		}
	}

	if server := h.Get("Server"); server != "" {
		ls := strings.ToLower(server)
		for _, sp := range serverProducts {
			if !strings.Contains(ls, sp.token) {
				continue
			}
			// Behind a CDN the Server header can be the edge's or the
			// origin's: not certain either way.
			c := Certain
			if behindEdge {
				c = Firm
			}
			p.Add(Server, sp.server, c, ev("Server: "+server))
			if sp.language != "" {
				p.Add(Language, sp.language, c, ev("Server: "+server))
			}
			if sp.os != "" {
				p.Add(OS, sp.os, c, ev("Server: "+server))
			}
			break
		}
		if unixMarker.MatchString(server) {
			p.Add(OS, "unix", Certain, ev("Server: "+server))
		}
	}

	for _, v := range h.Values("X-Powered-By") {
		lv := strings.ToLower(v)
		switch {
		case strings.HasPrefix(lv, "php"):
			p.Add(Language, "php", Certain, ev("X-Powered-By: "+v))
			if unixMarker.MatchString(v) {
				p.Add(OS, "unix", Certain, ev("X-Powered-By: "+v))
			}
		case strings.HasPrefix(lv, "asp.net"):
			// Added by IIS: ASP.NET on Windows.
			p.Add(Language, "aspnet", Certain, ev("X-Powered-By: "+v))
			p.Add(OS, "windows", Certain, ev("X-Powered-By: "+v))
		case strings.HasPrefix(lv, "express"):
			p.Add(Language, "node", Certain, ev("X-Powered-By: "+v))
			p.Add(Framework, "express", Certain, ev("X-Powered-By: "+v))
		case strings.HasPrefix(lv, "next.js"):
			p.Add(Language, "node", Certain, ev("X-Powered-By: "+v))
			p.Add(Framework, "next.js", Certain, ev("X-Powered-By: "+v))
		case strings.Contains(lv, "servlet") || strings.Contains(lv, "jsp"):
			p.Add(Language, "java", Certain, ev("X-Powered-By: "+v))
		case strings.HasPrefix(lv, "plesklin"):
			p.Add(OS, "unix", Certain, ev("X-Powered-By: "+v))
		case strings.HasPrefix(lv, "pleskwin"):
			p.Add(OS, "windows", Certain, ev("X-Powered-By: "+v))
		}
	}
	if v := h.Get("X-AspNet-Version"); v != "" { // ASP.NET Framework: Windows
		p.Add(Language, "aspnet", Certain, ev("X-AspNet-Version: "+v))
		p.Add(OS, "windows", Certain, ev("X-AspNet-Version: "+v))
	}
	if v := h.Get("X-AspNetMvc-Version"); v != "" {
		p.Add(Language, "aspnet", Certain, ev("X-AspNetMvc-Version: "+v))
		p.Add(Framework, "aspnet-mvc", Certain, ev("X-AspNetMvc-Version: "+v))
	}
	if v := h.Get("X-Runtime"); v != "" {
		p.Add(Framework, "rails", Firm, ev("X-Runtime: "+v))
	}
	if v := h.Get("X-Debug-Token"); v != "" {
		p.Add(Framework, "symfony", Firm, ev("X-Debug-Token header (Symfony's profiler)"))
	}
	if v := h.Get("X-Drupal-Cache") + h.Get("X-Drupal-Dynamic-Cache"); v != "" {
		p.Add(Framework, "drupal", Certain, ev("X-Drupal-Cache header"))
	}
	if v := h.Get("X-Generator"); v != "" {
		p.generator(v, ev("X-Generator: "+v))
	}

	for _, sc := range h.Values("Set-Cookie") {
		name, value, _ := strings.Cut(sc, "=")
		name = strings.TrimSpace(name)
		if laravelEncrypted(value) {
			p.Add(Framework, "laravel", Certain, ev("cookie "+name+" (Laravel's encrypted format)"))
		}
		for _, cs := range cookieSignals {
			if strings.HasPrefix(name, cs.prefix) {
				p.Add(cs.dim, cs.name, cs.c, ev("cookie "+name))
			}
		}
		if drupalSession.MatchString(name) {
			p.Add(Framework, "drupal", Certain, ev("cookie "+name))
		}
	}

	// Default error pages name the component that answered (Tomcat, which
	// sends no Server header by default, among them): see errorPages.

	if ex.Response.StatusCode >= 400 {
		p.fromErrorPage(ex.Body, ev)
	}
	p.fromMarkers(ex, ev)

	ct := strings.ToLower(h.Get("Content-Type"))
	if !strings.Contains(ct, "html") || ex.Response.StatusCode >= 400 {
		return // markers and extensions count on pages the application served
	}
	if langs := ExtensionLanguages(ex.Request.URL.Path); len(langs) == 1 {
		p.Add(Language, langs[0], Certain, ev("page "+ex.Request.URL.Path))
	} else if len(langs) > 1 {
		for _, l := range langs {
			p.Add(Language, l, Tentative, ev("page "+ex.Request.URL.Path))
		}
	}
	body := ex.Body
	if m := generatorRe.FindSubmatch(body); m != nil {
		p.generator(string(m[1]), ev("generator: "+string(m[1])))
	}
	if bytes.Contains(body, viewState) {
		p.Add(Language, "aspnet", Certain, ev("__VIEWSTATE field"))
	}
	// The CSRF fields frameworks render in their forms.
	if bytes.Contains(body, djangoCSRF) {
		p.Add(Framework, "django", Certain, ev("csrfmiddlewaretoken field"))
	}
	if bytes.Contains(body, railsAuthenticity) {
		p.Add(Framework, "rails", Certain, ev("authenticity_token field"))
	}
	if symfonyCSRF.Match(body) {
		p.Add(Framework, "symfony", Certain, ev("name[_token] field"))
	} else if bytes.Contains(body, symfonyLogin) && bytes.Contains(body, symfonyLoginCSRF) {
		p.Add(Framework, "symfony", Certain, ev("_username and _csrf_token field"))
	}
	if bytes.Contains(body, aspnetVerification) {
		p.Add(Language, "aspnet", Certain, ev("__RequestVerificationToken field"))
	}
	if railsCSRF.Match(body) {
		p.Add(Framework, "rails", Firm, ev("Rails CSRF meta tag"))
	}
	if wpContent.Match(body) {
		p.Add(Framework, "wordpress", Firm, ev("wp-content links"))
	}
	if bytes.Contains(body, nextData) {
		p.Add(Framework, "next.js", Firm, ev("__NEXT_DATA__"))
	}
	if NextAppRouter(ex) {
		p.Add(Language, "node", Firm, ev("Next.js App Router (Vary: next-router-state-tree, or self.__next_f)"))
		p.Add(Framework, "next.js", Certain, ev("Next.js App Router (Vary: next-router-state-tree, or self.__next_f)"))
	}
}

// generator records a generator (meta tag or X-Generator header).
func (p *Profile) generator(g string, ev Evidence) {
	lg := strings.ToLower(g)
	for _, fw := range []string{"wordpress", "drupal", "joomla", "magento", "typo3", "ghost"} {
		if strings.Contains(lg, fw) {
			p.Add(Framework, fw, Certain, ev)
		}
	}
}

// errorPlatforms maps error-message platforms to profile values.
var errorPlatforms = map[string][2]string{
	"mysql": {Database, "mysql"}, "maria": {Database, "mysql"}, "microsoft sql server": {Database, "mssql"},
	"postgresql": {Database, "postgresql"}, "oracle": {Database, "oracle"}, "sqlite": {Database, "sqlite"},
	"db2": {Database, "db2"}, "sybase": {Database, "sybase"}, "mongodb": {Database, "mongodb"},
	"php": {Language, "php"}, "asp.net": {Language, "aspnet"}, "java": {Language, "java"},
	"python": {Language, "python"}, "ruby": {Language, "ruby"}, "perl": {Language, "perl"},
	"coldfusion": {Language, "cfml"}, "node.js": {Language, "node"},
}

// FromErrors adds what error messages in a response reveal: the database
// and language that produced them (firm: one backend's error).
func (p *Profile) FromErrors(ex *httpx.Exchange, rules []errmsg.Rule) {
	if ex == nil || ex.Response == nil {
		return
	}
	for _, m := range errmsg.Find(rules, ex.Body, ex.Response.Header.Get("Content-Type")) {
		if t, ok := errorPlatforms[strings.ToLower(m.Rule.Platform)]; ok {
			p.Add(t[0], t[1], Firm, Evidence{Signal: m.Rule.Platform + " error: " + clip(m.Text), URL: ex.Request.URL.String()})
		}
	}
}

func clip(s string) string {
	if len(s) > 80 {
		return s[:80] + "…"
	}
	return s
}

// fromLinks adds the languages that the extensions of the site's own links
// and form actions show, fetched or not (a form that only posts, a link
// past the crawl's limit). A link is a weaker sign than a page that ran
// (it may be stale), so it is firm at most: it keeps a language in and
// shows it, and never rules another out. One link per language is cited.
func (p *Profile) fromLinks(target *url.URL, paths []string) {
	if p.Disabled {
		return
	}
	seen := map[string]bool{}
	for _, lp := range paths {
		langs := ExtensionLanguages(lp)
		c := Firm
		if len(langs) > 1 {
			c = Tentative
		}
		for _, l := range langs {
			if seen[l] {
				continue
			}
			seen[l] = true
			u := *target
			u.Path, u.RawQuery, u.Fragment = lp, "", ""
			p.Add(Language, l, c, Evidence{Signal: "link to " + lp, URL: u.String()})
		}
	}
}

// finish derives what the identified values imply: a framework's language.
// Any sign of a framework is a sign of its language, which keeps that
// language from being excluded; it is never certain (a framework's markers
// can be copied).
func (p *Profile) finish() {
	// A CDN or proxy in front: its headers are on the responses.
	if len(p.values[Edge]) > 0 {
		p.proxied = true
	}
	for _, v := range p.Values(Framework) {
		if l := frameworkLanguage[v.Name]; l != "" {
			c := Firm
			if v.Confidence < Certain {
				c = Tentative
			} else if serverGenerated(v) {
				// What the framework's own code sets or renders (its session
				// cookie, its CSRF field) rather than markup anyone could
				// copy: its language is certain too, and other languages'
				// payloads are left out (NetBox: Django's, Python).
				c = Certain
			}
			p.Add(Language, l, c, Evidence{Signal: "runs " + v.Name, URL: v.Evidence[0].URL})
		}
	}
}

// djangoCSRF, railsAuthenticity, and aspnetVerification are the CSRF
// fields Django's middleware, Rails' form helpers, and ASP.NET's
// anti-forgery render.
var (
	djangoCSRF         = []byte(`name="csrfmiddlewaretoken"`)
	railsAuthenticity  = []byte(`name="authenticity_token"`)
	aspnetVerification = []byte(`name="__RequestVerificationToken"`)
	// symfonyCSRF is the token field Symfony's forms add, within the form's
	// name (user_edit[_token]; Laravel's is _token alone), and the others the
	// names its form login reads.
	symfonyCSRF      = regexp.MustCompile(`<input[^>]+name="[A-Za-z]\w*\[_token\]"`)
	symfonyLogin     = []byte(`name="_username"`)
	symfonyLoginCSRF = []byte(`name="_csrf_token"`)
)

// serverGenerated reports whether a value rests, certainly, on what the
// framework's own code sets or renders: a cookie it names, or a form field
// it adds.
func serverGenerated(v *Value) bool {
	for _, e := range v.Evidence {
		if strings.HasPrefix(e.Signal, "cookie ") || strings.HasSuffix(e.Signal, " field") {
			return true
		}
	}
	return false
}

// laravelEncrypted reports whether a cookie's value is Laravel's encrypted
// payload: base64 of JSON with iv, value, and mac ("eyJpdiI6..."), which
// Laravel sets whatever an application names its cookies (BookStack's
// bookstack_session, its XSRF-TOKEN).
func laravelEncrypted(value string) bool {
	value, _, _ = strings.Cut(value, ";")
	if v, err := url.QueryUnescape(strings.TrimSpace(value)); err == nil {
		value = v
	}
	if !strings.HasPrefix(value, "eyJpdiI6") {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return false
	}
	var p struct {
		IV    string `json:"iv"`
		Value string `json:"value"`
		MAC   string `json:"mac"`
	}
	return json.Unmarshal(b, &p) == nil && p.IV != "" && p.Value != "" && p.MAC != ""
}
