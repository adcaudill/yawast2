package stack

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
)

// page builds an exchange for path with headers (name, value pairs) and body.
func page(path string, status int, body string, hdr ...string) *httpx.Exchange {
	u, _ := url.Parse("https://example.test" + path)
	h := http.Header{}
	for i := 0; i+1 < len(hdr); i += 2 {
		h.Add(hdr[i], hdr[i+1])
	}
	if h.Get("Content-Type") == "" {
		h.Set("Content-Type", "text/html; charset=utf-8")
	}
	return &httpx.Exchange{Request: &http.Request{Method: "GET", URL: u}, Response: &http.Response{StatusCode: status, Header: h}, Body: []byte(body)}
}

func TestASPNETOnIIS(t *testing.T) {
	p := FromExchanges(engine.Settings{},
		page("/", 200, `<form><input type="hidden" name="__VIEWSTATE" value="x"></form>`,
			"Server", "Microsoft-IIS/10.0", "X-Powered-By", "ASP.NET", "Set-Cookie", "ASP.NET_SessionId=abc; path=/"),
		page("/Default.aspx", 200, "<p>home</p>"))
	if !p.Has(OS, "windows", Certain) || !p.Has(Language, "aspnet", Certain) || !p.Has(Server, "iis", Certain) {
		t.Fatalf("profile: %s", p.Summary())
	}
	for _, c := range []struct {
		dim   string
		names []string
		want  bool
	}{
		{Language, []string{"php"}, true},
		{Language, []string{"cfml"}, true},
		{Language, []string{"asp", "aspnet"}, false}, // .asp pages may run here
		{OS, []string{"unix"}, true},
		{OS, []string{"windows"}, false},
		{Server, []string{"nginx"}, true},
		{Database, []string{"mysql"}, false}, // never excluded
	} {
		if got, why := p.Excludes(c.dim, c.names...); got != c.want {
			t.Errorf("Excludes(%s, %v) = %v (%s)", c.dim, c.names, got, why)
		}
	}
}

func TestMixedLanguagesExcludeNothing(t *testing.T) {
	// An ASP.NET site whose /blog/ runs WordPress: PHP must not be excluded.
	p := FromExchanges(engine.Settings{},
		page("/", 200, "", "X-Powered-By", "ASP.NET"),
		page("/blog/", 200, `<link href="/blog/wp-content/themes/x.css">`))
	if ex, _ := p.Excludes(Language, "php"); ex {
		t.Errorf("PHP excluded despite WordPress on /blog/: %s", p.Summary())
	}
}

// TestSymfony: the names Symfony gives its forms' token and its login's
// fields mean PHP, so other languages' payloads are left out; Laravel's
// _token, and a field that only ends the same, don't mean Symfony.
func TestSymfony(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]bool{
		`<input type="hidden" id="t" name="user_edit[_token]" value="x">`:                          true,
		`<input name="_username"><input name="_password"><input type="hidden" name="_csrf_token">`: true,
		`<input type="hidden" name="_token" value="x">`:                                            false,
		`<input type="hidden" name="_csrf_token" value="x">`:                                       false, // Phoenix
		`<p>name="form[_token]"</p>`:                                                               false,
	} {
		p := FromExchanges(engine.Settings{}, page("/", 200, body))
		if got := p.Has(Framework, "symfony", Certain); got != want {
			t.Errorf("%s: Symfony %v, want %v", body, got, want)
		}
		if ex, _ := p.Excludes(Language, "python"); ex != want {
			t.Errorf("%s: Python left out %v, want %v", body, ex, want)
		}
	}
}

// TestAPIErrors: the JSON errors of the frameworks behind APIs name their
// language; an error of another shape doesn't.
func TestAPIErrors(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]string{
		`{"detail":[{"type":"int_parsing","loc":["path","id"],"msg":"Input should be a valid integer","input":"x"}]}`:                                                                                      "python",
		`{"timestamp":"2026-01-01T00:00:00.000+00:00","status":404,"error":"Not Found","path":"/x"}`:                                                                                                       "java",
		`{"message":"Cannot GET /x","error":"Not Found","statusCode":404}`:                                                                                                                                 "node",
		`{"type":"https://tools.ietf.org/html/rfc9110#section-15.5.1","title":"One or more validation errors occurred.","status":400,"traceId":"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-00"}`: "aspnet",
		`{"message":"Not Found"}`: "",
	} {
		p := FromExchanges(engine.Settings{}, page("/x", 404, body, "Content-Type", "application/json"))
		got := ""
		if vs := p.Values(Language); len(vs) > 0 {
			got = vs[0].Name
		}
		if got != want {
			t.Errorf("%s: %q, want %q", body, got, want)
		}
	}
}

func TestUnknownExcludesNothing(t *testing.T) {
	p := FromExchanges(engine.Settings{}, page("/", 200, "<p>hello</p>"))
	for _, dim := range []string{OS, Server, Language, Framework} {
		if ex, _ := p.Excludes(dim, "anything"); ex {
			t.Errorf("%s excluded with no evidence", dim)
		}
	}
}

func TestEdgeHidesOrigin(t *testing.T) {
	// Behind Cloudflare, "Server: nginx" may be either: not certain.
	p := FromExchanges(engine.Settings{}, page("/", 200, "", "Server", "nginx", "CF-RAY", "abc"))
	if p.Has(Server, "nginx", Certain) || !p.Has(Edge, "cloudflare", Certain) {
		t.Errorf("profile: %s", p.Summary())
	}
	if ex, _ := p.Excludes(Server, "apache"); ex {
		t.Error("an edge's Server header excludes nothing")
	}
	if !strings.Contains(p.Summary(), "behind cloudflare") {
		t.Errorf("summary: %s", p.Summary())
	}
}

func TestUnixPHP(t *testing.T) {
	p := FromExchanges(engine.Settings{},
		page("/", 200, `<meta name="generator" content="WordPress 6.4.2">`, "Server", "Apache/2.4.57 (Debian)",
			"X-Powered-By", "PHP/8.2.7", "Set-Cookie", "PHPSESSID=1"),
		page("/missing", 500, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '' at line 1"))
	if !p.Has(OS, "unix", Certain) || !p.Has(Framework, "wordpress", Certain) || !p.Has(Database, "mysql", Firm) {
		t.Fatalf("profile: %s", p.Summary())
	}
	if ex, _ := p.Excludes(OS, "windows"); !ex {
		t.Error("windows not excluded on Debian")
	}
	if ex, _ := p.Excludes(Language, "asp", "aspnet"); !ex {
		t.Error("ASP not excluded on a PHP site")
	}
	if got := p.Summary(); got != "apache, unix, php, wordpress, mysql" {
		t.Errorf("summary: %q", got)
	}
}

func TestSettings(t *testing.T) {
	p := FromExchanges(engine.Settings{Assume: []string{"linux", "language:php"}}, page("/", 200, ""))
	if ex, _ := p.Excludes(OS, "windows"); !ex {
		t.Error("--assume linux excludes windows")
	}
	p = FromExchanges(engine.Settings{Stack: "off"}, page("/", 200, "", "X-Powered-By", "ASP.NET"))
	if ex, _ := p.Excludes(Language, "php"); ex {
		t.Error("--stack off excludes nothing")
	}
	if _, _, err := ParseAssumption("klingon"); err == nil {
		t.Error("unknown names are rejected")
	}
}

func TestRequirement(t *testing.T) {
	r := ParseRequirement("server:nginx")
	if r.Dimension != Server || len(r.Names) != 1 || r.Names[0] != "nginx" {
		t.Errorf("%+v", r)
	}
	if r := ParseRequirement("asp|aspnet"); r.Dimension != Language || len(r.Names) != 2 {
		t.Errorf("%+v", r)
	}
}

// TestTomcatErrorPage: Tomcat sends no Server header; its error pages name
// it, or keep its style with showServerInfo off. They identify Tomcat but
// exclude nothing (another server may be in front, or another language
// elsewhere on the site).
func TestTomcatErrorPage(t *testing.T) {
	const style = `<style type="text/css">body {font-family:Tahoma,Arial,sans-serif;}</style>`
	p := FromExchanges(engine.Settings{}, page("/", 200, "<p>home</p>"),
		page("/x.jsp", 404, `<!doctype html><html lang="en"><head><title>HTTP Status 404 – Not Found</title>`+style+
			`</head><body><h3>Apache Tomcat/11.0.29</h3></body></html>`))
	if !p.Has(Server, "tomcat", Firm) || !p.Has(Language, "java", Firm) {
		t.Errorf("banner: %s", p.Summary())
	}
	for _, c := range [][2]string{{Server, "nginx"}, {Language, "php"}} {
		if ex, _ := p.Excludes(c[0], c[1]); ex {
			t.Errorf("a Tomcat error page excludes %s %s", c[0], c[1])
		}
	}
	p = FromExchanges(engine.Settings{}, page("/x", 404, `<title>HTTP Status 404 – Not Found</title>`+style))
	if !p.Has(Server, "tomcat", Firm) {
		t.Errorf("style only: %s", p.Summary())
	}
}

// TestGitea: Gitea's session cookie names it, and says Go (firm, as a
// framework's language is: its markers can be copied).
func TestGitea(t *testing.T) {
	p := FromExchanges(engine.Settings{}, page("/", 200, "<p>Gitea: Git with a cup of tea</p>",
		"Set-Cookie", "i_like_gitea=abc; Path=/; HttpOnly", "Set-Cookie", "_csrf=x; Path=/"))
	if !p.Has(Framework, "gitea", Certain) || !p.Has(Language, "go", Firm) {
		t.Fatalf("profile: %s", p.Summary())
	}
}

// TestDjango: Django's CSRF field (and cookie) say Django, certainly, and
// so Python: other languages' payloads don't apply. A framework known
// only from markup anyone could copy (wp-content links) keeps its
// language firm.
func TestDjango(t *testing.T) {
	p := FromExchanges(engine.Settings{}, page("/login/", 200,
		`<form method="post"><input type="hidden" name="csrfmiddlewaretoken" value="x"><input name="username"></form>`,
		"Server", "Unit/1.33.0", "Set-Cookie", "csrftoken=abc; Path=/; SameSite=Lax"))
	if !p.Has(Framework, "django", Certain) || !p.Has(Language, "python", Certain) {
		t.Fatalf("profile: %s", p.Summary())
	}
	if ex, _ := p.Excludes(Language, "php", "ruby", "perl", "node"); !ex {
		t.Error("other languages not excluded on Django")
	}
	q := FromExchanges(engine.Settings{}, page("/", 200, `<link href="/wp-content/themes/x/style.css">`))
	if q.Has(Language, "php", Certain) {
		t.Errorf("a copied marker made PHP certain: %s", q.Summary())
	}
}

// TestFrameworkSignals: what frameworks set or render, and the language
// each makes certain.
func TestFrameworkSignals(t *testing.T) {
	for _, c := range []struct {
		name, body string
		hdr        []string
		dim, value string
		language   string
	}{
		{"Redmine", "", []string{"Set-Cookie", "_redmine_session=abc; path=/"}, Framework, "rails", "ruby"},
		{"a Rails form", `<form><input type="hidden" name="authenticity_token" value="x"></form>`, nil, Framework, "rails", "ruby"},
		{"Sinatra", "", []string{"Set-Cookie", "rack.session=abc; path=/"}, Language, "ruby", "ruby"},
		{"Directus", "", []string{"Set-Cookie", "directus_session_token=abc; path=/"}, Framework, "directus", "node"},
		{"CodeIgniter", "", []string{"Set-Cookie", "ci_session=abc; path=/"}, Framework, "codeigniter", "php"},
		{"Drupal", "", []string{"Set-Cookie", "SESS0123456789abcdef0123456789abcdef=abc; path=/"}, Framework, "drupal", "php"},
		{"an ASP.NET form", `<form><input name="__RequestVerificationToken" type="hidden" value="x"></form>`, nil, Language, "aspnet", "aspnet"},
		{"Perl CGI::Session", "", []string{"Set-Cookie", "CGISESSID=abc; path=/"}, Language, "perl", "perl"},
	} {
		p := FromExchanges(engine.Settings{}, page("/", 200, "<html>"+c.body+"</html>", c.hdr...))
		if !p.Has(c.dim, c.value, Certain) || !p.Has(Language, c.language, Certain) {
			t.Errorf("%s: %s", c.name, p.Summary())
		}
	}
	if p := FromExchanges(engine.Settings{}, page("/", 200, "<html></html>", "X-Debug-Token", "abc123")); !p.Has(Framework, "symfony", Firm) {
		t.Errorf("Symfony's profiler: %s", p.Summary())
	}
}

// TestLaravelEncryptedCookie: Laravel's encrypted cookie format names it,
// whatever the cookie is called; other base64 JSON doesn't.
func TestLaravelEncryptedCookie(t *testing.T) {
	// {"iv":"AAAA","value":"BBBB","mac":"cccc","tag":""}
	laravel := "eyJpdiI6IkFBQUEiLCJ2YWx1ZSI6IkJCQkIiLCJtYWMiOiJjY2NjIiwidGFnIjoiIn0%3D; path=/; httponly"
	for v, want := range map[string]bool{
		laravel:                true,
		"eyJpdiI6IkFBQUEifQ==": false, // {"iv":"AAAA"} only
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig": false, // a JWT
		"abc123": false,
	} {
		if got := laravelEncrypted(v); got != want {
			t.Errorf("laravelEncrypted(%q) = %v", v, got)
		}
	}
}
