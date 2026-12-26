// Package facts declares the knowledge-base keys shared between checks.
// A key is the contract between the check that produces a fact and the
// checks that consume it; document which phase populates each.
package facts

import (
	"crypto/tls"
	"crypto/x509"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/apidesc"
	"github.com/adcaudill/yawast2/internal/browser"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/fieldrule"
	"github.com/adcaudill/yawast2/internal/formintent"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/internal/tlsprobe"
)

var (
	// Root is the response to the target URL. Set in PhaseRecon.
	Root = engine.NewKey[*httpx.Exchange]("http.root")

	// Pages are in-scope responses collected during discovery (crawled pages,
	// including Root, and discovered files). Appended in PhaseDiscovery.
	Pages = engine.NewKey[[]*httpx.Exchange]("http.pages")

	// Points are injection points, de-duplicated by each producer. Appended
	// in PhaseDiscovery.
	Points = engine.NewKey[[]inject.Point]("inject.points")
	// TargetPoints are the parameters of the target request itself
	// (discovery.target), tested first with the values given.
	TargetPoints = engine.NewKey[[]inject.Point]("inject.target-points")
	// ProductDirs are directories recognized products serve files from
	// (internal/endpoints), for http.static-traversal.
	ProductDirs = engine.NewKey[[]string]("catalog.product-dirs")

	// Scripts are same-origin JavaScript responses: crawled, or fetched by
	// js.libraries because a page referenced them. Appended in
	// PhaseAnalysis (for the active and final phases).
	Scripts = engine.NewKey[[]*httpx.Exchange]("http.scripts")

	// Subdomains are names under the target's domain that dns.subdomains
	// found (resolving, or with a CNAME). Appended in PhaseRecon.
	Subdomains = engine.NewKey[[]string]("dns.subdomains")

	// ErrorPages are error responses to requests for nonexistent paths, used
	// to fingerprint servers from their default error pages. Appended in
	// PhaseDiscovery.
	ErrorPages = engine.NewKey[[]*httpx.Exchange]("http.error-pages")
	// NotInjectionErrors are database errors SQL injection's probes caused
	// that it ruled out as injection (an unknown column name, which letters
	// get as well): http.errors reports them as errors shown.
	NotInjectionErrors = engine.NewKey[[]*httpx.Exchange]("sqli.not-injection-errors")

	// RefusedRoutes are API routes that answered 401 or 403 to a request
	// without parameters, declaring none (discovery.wp-rest's): a route
	// may refuse until it's sent the parameter it reads (Paid Memberships
	// Pro's order route, until code), for discovery.params to find.
	// Appended in PhaseAnalysis.
	RefusedRoutes = engine.NewKey[[]*httpx.Exchange]("http.refused-routes")

	// Forms are HTML forms found while crawling. Appended in PhaseDiscovery.
	// ClientRoutes are a single-page application's own pages, from its
	// router's table and the links it draws (with the fragment, for an app
	// routed by it: /#/search), and the query parameters its code reads.
	// Appended by discovery.render.
	ClientRoutes = engine.NewKey[[]ClientRoute]("spa.routes")

	Forms = engine.NewKey[[]Form]("html.forms")

	// SitemapURLs are in-scope page URLs listed in the target's sitemaps, in
	// document order, used to seed the crawler. Appended in PhaseRecon.
	SitemapURLs = engine.NewKey[[]*url.URL]("sitemap.urls")

	// RobotsPaths are in-scope paths named by robots.txt Allow and Disallow
	// rules, used to seed the crawler. Appended in PhaseRecon.
	RobotsPaths = engine.NewKey[[]*url.URL]("robots.paths")

	// WordlistHits are responses to wordlist entries that exist (2xx, not a
	// soft 404), used to seed the crawler. Appended in PhaseRecon.
	WordlistHits = engine.NewKey[[]WordlistHit]("wordlist.hits")

	// DSStoreURLs are URLs of the names listed in .DS_Store files, used to
	// seed the crawler. Appended in PhaseRecon.
	DSStoreURLs = engine.NewKey[[]*url.URL]("ds-store.urls")

	// DSStoreChecked are directories (paths ending in "/") whose .DS_Store
	// was requested. Appended in PhaseRecon and PhaseActive.
	DSStoreChecked = engine.NewKey[[]string]("ds-store.checked")

	// TLS is the result of a TLS handshake with the target. Set in
	// PhaseRecon by tls.certificate, for HTTPS targets.
	TLS = engine.NewKey[TLSInfo]("tls.info")

	// TLSScan is the enumeration of the target's TLS configuration. Set in
	// PhaseRecon by tls.config, for HTTPS targets.
	TLSScan = engine.NewKey[*tlsprobe.Result]("tls.scan")

	// TLSRules are the TLS rules the scan reported (tls.*), and the HSTS
	// header's verdict ("hsts:checked", and its rules), for tls.grade.
	TLSRules = engine.NewKey[[]string]("tls.rules")

	// LinkedPaths are the paths of same-origin links, form actions, and
	// redirects the crawler saw, whether or not it fetched them. Appended
	// in PhaseDiscovery.
	LinkedPaths = engine.NewKey[[]string]("crawl.linked-paths")

	// APIRequests are the requests (XHR and fetch) that client-rendered
	// pages made while rendered in a browser. Appended in PhaseAnalysis by
	// discovery.render.
	APIRequests = engine.NewKey[[]browser.Request]("render.api-requests")

	// ClientForms are the forms whose limits the browser found
	// (discovery.form-limits). Appended in PhaseAnalysis.
	ClientForms = engine.NewKey[[]ClientForm]("form.client-limits")

	// LoadedFiles are the URLs of the files in scope rendered pages
	// loaded by GET: frames' documents, scripts, stylesheets (what their
	// HTML may not name; a frame a script added).
	LoadedFiles = engine.NewKey[[]string]("render.loaded-files")

	// CapturedLogins are sign-in and reset requests captured by submitting,
	// in a browser, screens whose scripts send the credentials (no HTML
	// form). Appended in PhaseAnalysis by discovery.render.
	CapturedLogins = engine.NewKey[[]CapturedLogin]("render.captured-logins")

	// Session is set in PhaseRecon by auth.login when the scan has signed
	// in: requests carry the session from then on.
	Session = engine.NewKey[SessionInfo]("auth.session")

	// Usernames are accounts the site disclosed (WordPress's REST API and
	// author archives), published in the analysis phase: auth.user-enum
	// tries them on login forms.
	Usernames = engine.NewKey[[]string]("auth.usernames")

	// PasswordURLs are URLs a browser put a password in, signing in (the
	// scan's account, by auth.login in PhaseRecon) or submitting a scripted
	// sign-in screen with a probe password (discovery.render, in
	// PhaseAnalysis): http.urls reports them.
	PasswordURLs = engine.NewKey[[]PasswordURL]("auth.password-urls")

	// Proxy is what recon.proxy (PhaseDiscovery) found of a reverse proxy
	// in front of the target: the stack profile reads it.
	Proxy = engine.NewKey[ProxyInfo]("recon.proxy")

	// OAuthFlows are the OAuth flows auth.oauth found: authorization
	// requests the site sends browsers to.
	OAuthFlows = engine.NewKey[[]OAuthFlow]("oauth.flows")

	// APIOperations are the operations of the OpenAPI documents the scan
	// read (given or found), with what each says of its security and its
	// answers. Appended in PhaseAnalysis by discovery.openapi.
	APIOperations = engine.NewKey[[]apidesc.Operation]("openapi.operations")
	// LivePoints are points of those operations with values the API was
	// seen to accept (discovery.api-values), by the key of the point each
	// takes the place of.
	LivePoints = engine.NewKey[map[string]inject.Point]("openapi.live-points")

	// WebSockets are the site's WebSocket endpoints http.websocket opened
	// as the site's own page would (PhaseActive), for checks that talk to
	// them again (auth.sessions, after signing out).
	WebSockets = engine.NewKey[[]WebSocketEndpoint]("websocket.endpoints")
)

// ProxyInfo describes the tiers serving the target: Front answered requests
// the first server to read them rejects (a malformed request), Origin a
// request for a missing page; each a stack value (nginx, apache, haproxy,
// cloudflare, ...), "" when not recognized. Proxied is set when the
// evidence shows more than one tier.
type ProxyInfo struct {
	Front, FrontDim   string
	Origin, OriginDim string
	Proxied           bool
	Evidence          []string
}

// PasswordURL is a URL a browser put a password in.
type PasswordURL struct {
	Page  *url.URL // the sign-in page
	URL   *url.URL // the request, or the page signing in led to
	Param string   // the query parameter holding the password
	// Request says the password was sent in a request's URL; otherwise,
	// signing in led to a page whose URL holds it.
	Request bool
	Method  string
}

// PasswordParam returns the query parameter of u whose value is password,
// or "".
func PasswordParam(u *url.URL, password string) string {
	if u == nil || password == "" {
		return ""
	}
	q := u.Query()
	names := make([]string, 0, len(q))
	for name := range q {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if slices.Contains(q[name], password) {
			return name
		}
	}
	return ""
}

// TLSInfo describes a TLS handshake with the target and its certificate.
type TLSInfo struct {
	Addr       string // host:port
	ServerName string // the SNI sent ("" for IP addresses)
	State      *tls.ConnectionState
	// Issuer is the leaf's issuer (served or fetched through AIA), if known.
	Issuer *x509.Certificate
	// Public reports whether the certificate chains to Mozilla's root store,
	// so public-PKI rules (CA/Browser Forum, CT) apply.
	Public bool
}

// WordlistHit is content found by requesting a wordlist entry.
type WordlistHit struct {
	List     string // "files" or "dirs"
	Exchange *httpx.Exchange
}

// Form is an HTML form and the page it was found on.
type Form struct {
	Page *url.URL
	Form htmlx.Form
	// Rendered marks forms found by rendering the page in a browser (they
	// are not in the HTML the server sends).
	Rendered bool
}

// ClientRoute is a page a single-page application draws: its URL (the
// route in the fragment, for a hash-routed app), and the query parameters
// its code reads (on this route if known, else anywhere in the app).
type ClientRoute struct {
	URL    *url.URL
	Params []string
}

// SessionInfo describes the scan's signed-in session.
type SessionInfo struct {
	LoginURL *url.URL
	User     string
	// Cookie is the session's cookies after signing in, as a Cookie header
	// value (secrets: for checks that inspect them, never for reports).
	Cookie string
	// Landing is the page signing in led to (where the app starts: the
	// target itself may be a 404 once signed in, as WebGoat's /WebGoat/ is).
	Landing *url.URL
	// AdminLanding is the page signing in to the administration led to,
	// where it has its own sign-in (auth.Form.AdminURL).
	AdminLanding *url.URL
	// SameSite is each session cookie's SameSite attribute, as the browser
	// holds it ("" when the cookie has none: a script's document.cookie
	// sets none, and no Set-Cookie header shows it).
	SameSite map[string]string
	// CodeEmailed says the site emailed a code to sign in with, after the
	// password.
	CodeEmailed bool
}

// WebSocketEndpoint is a WebSocket as the site's page opens it: its URL
// (ws: or wss:), its client (websocket, socket.io, graphql, ...), and the
// subprotocols it asks for.
type WebSocketEndpoint struct {
	URL       *url.URL
	Kind      string
	Protocols []string
}

// CapturedLogin is a credential request captured from a scripted screen:
// Point is its username field, with the probe value the browser submitted.
type CapturedLogin struct {
	Page     *url.URL
	Point    inject.Point
	Password bool // the screen had a password input (a sign-in, not a reset)
	Status   int  // the response status the browser received
}

// SortedPages returns Root followed by the other collected pages ordered by
// URL and method, without duplicates. Concurrent discovery checks append to
// Pages in nondeterministic order; checks that report the "first" page
// showing something should use this for stable results.
func SortedPages(kb *engine.KB) []*httpx.Exchange {
	var out []*httpx.Exchange
	seen := map[*httpx.Exchange]bool{}
	if root, ok := engine.Get(kb, Root); ok && root != nil {
		out = append(out, root)
		seen[root] = true
	}
	rest := engine.Slice(kb, Pages)
	sort.SliceStable(rest, func(i, j int) bool {
		a, b := rest[i].Request, rest[j].Request
		if a.URL.String() != b.URL.String() {
			return a.URL.String() < b.URL.String()
		}
		return a.Method < b.Method
	})
	for _, ex := range rest {
		if !seen[ex] {
			seen[ex] = true
			out = append(out, ex)
		}
	}
	return out
}

// ClientForm is a form tried in the browser, with its requests held.
type ClientForm struct {
	Page *url.URL
	Form htmlx.Form
	// Values are ones the page sent the form with, by field name. Changed
	// are the fields that needed another value than the one the checks
	// fill in by themselves (inject.PlausibleValue).
	Values  map[string]string
	Changed []string
	// Limits are the ones only the page's script has.
	Limits []ClientLimit
	// Points are the request's parameters, when the script sends something
	// other than the form itself (a JSON request to an API).
	Points []inject.Point
}

// ClientLimit is a limit the page's script keeps to: it doesn't send
// its Value.
type ClientLimit struct {
	Field string
	fieldrule.Break
}

// accepted gives a form's points the values its page was found to take.
func accepted(forms []ClientForm, p inject.Point) inject.Point {
	if len(p.Body) == 0 || p.Restore != nil || (p.Location != inject.LocForm && p.Location != inject.LocMultipart) {
		return p
	}
	for _, f := range forms {
		if len(f.Changed) == 0 || f.Form.Action == nil || f.Form.Action.Path != p.URL.Path || !strings.EqualFold(f.Form.Method, p.Method) {
			continue
		}
		body := url.Values{}
		for k, vs := range p.Body {
			body[k] = slices.Clone(vs)
		}
		same := true
		for _, name := range f.Changed {
			same = same && body.Has(name)
			body.Set(name, f.Values[name])
		}
		if !same {
			continue // another form with the same action
		}
		p.Body = body
		if slices.Contains(f.Changed, p.Name) {
			p.Value = f.Values[p.Name]
		}
		return p
	}
	return p
}

// InjectionPoints returns the points the injection checks test: the target
// request's first, then those discovered, once each (by Point.Key), and
// only the parameters named by --param, if any.
func InjectionPoints(env *engine.Env) []inject.Point {
	seen := map[string]int{} // key: its index in out
	var out []inject.Point
	forms := engine.Slice(env.KB, ClientForms)
	live, _ := engine.Get(env.KB, LivePoints)
	scripted := map[string]inject.Point{} // forms as their scripts send them, by address
	for _, p := range append(engine.Slice(env.KB, TargetPoints), engine.Slice(env.KB, Points)...) {
		if strings.HasPrefix(p.Source, "scripted-form@") {
			if k := p.Method + " " + p.URL.String(); p.Body != nil && scripted[k].Body == nil {
				scripted[k] = p
			}
		}
		if len(env.Settings.Params) > 0 && !slices.Contains(env.Settings.Params, p.Name) {
			continue
		}
		if ownSignInName(env, p) {
			continue
		}
		if q, ok := live[p.Key()]; ok && strings.HasPrefix(p.Source, "openapi@") {
			p = q
		}
		p = accepted(forms, p)
		k := p.Key()
		i, dup := seen[k]
		if !dup {
			seen[k] = len(out)
			out = append(out, p)
			continue
		}
		// The same input seen again: one with a value is kept over one
		// without (a link's empty target= beside a product's known
		// target=db_sql.php: the value shows what the input takes).
		old := out[i]
		if old.Value == "" && p.Value != "" {
			out[i], old = p, p
		}
		others := out[i]
		others.Others = slices.Clone(others.Others)
		others.AlsoSeen(p)
		others.AlsoSeen(old)
		out[i] = others
	}
	for i, p := range out {
		for _, sent := range scripted {
			p.Body = scriptSet(p, sent)
		}
		out[i].Body = p.Body
	}
	return perRoute(asEdits(out, engine.Slice(env.KB, Forms)))
}

// asEdits gives the inputs of an edit form that a browser was seen sending
// what the form on its page says: how to put the record back, and which of
// its fields aren't tested (BookStack's language, kept as a payload).
func asEdits(pts []inject.Point, onPages []Form) []inject.Point {
	isForm := func(p inject.Point) bool { return p.Location == inject.LocForm || p.Location == inject.LocMultipart }
	forms, tested := map[string][]inject.Point{}, map[string]bool{}
	at := func(p inject.Point) string { return strings.ToUpper(p.Method) + " " + p.URL.Path }
	for _, p := range pts {
		if isForm(p) && p.Restore != nil {
			forms[at(p)] = append(forms[at(p)], p)
			tested[at(p)+" "+p.Name] = true
		}
	}
	for _, f := range onPages {
		if p, ok := inject.EditPoint(f.Form); ok {
			forms[at(p)] = append(forms[at(p)], p)
		}
	}
	if len(forms) == 0 {
		return pts
	}
	var out []inject.Point
	for _, p := range pts {
		// Any input of the request: one in its address sends the form too.
		if len(p.Body) > 0 && p.Restore == nil {
			i := slices.IndexFunc(forms[at(p)], func(f inject.Point) bool { return sentWhole(f, p) })
			if i >= 0 {
				f := forms[at(p)][i]
				if isForm(p) && f.Intent == formintent.Edit && f.Restore.Has(p.Name) && !tested[at(p)+" "+p.Name] {
					continue
				}
				p.Restore, p.Intent, p.SavesMany = f.Restore, f.Intent, f.SavesMany
				p.Seen = f.Seen
			}
		}
		out = append(out, p)
	}
	return out
}

// sentWhole reports whether p's body is that of the edit form f: nearly all
// its fields (a browser sends no list with nothing chosen), and the same
// action on the same record.
func sentWhole(f, p inject.Point) bool {
	missing := 0
	for k := range f.Restore {
		if !p.Body.Has(k) {
			missing++
		} else if sameForm.MatchString(k) && f.Restore.Get(k) != p.Body.Get(k) {
			return false
		}
	}
	return missing*4 <= len(f.Restore)
}

// sameForm names the fields that tell a page's forms apart.
var sameForm = regexp.MustCompile(`(?i)^(?:action|act|do|op|task|mode|cmd|_method)$|(?:^|[_.\[a-z])id\]?$`)

// scriptSet is a form's body with the fields the page left empty as its
// script set them on sending it (OpenEMR's reports run only with
// form_refresh=true, which their Refresh link sets).
func scriptSet(old, sent inject.Point) url.Values {
	if old.Restore != nil || !strings.EqualFold(old.Method, sent.Method) || old.URL.Path != sent.URL.Path ||
		(old.Location != inject.LocForm && old.Location != inject.LocMultipart) {
		return old.Body
	}
	for k := range sent.Body {
		if !old.Body.Has(k) {
			return old.Body // another form with the same action
		}
	}
	var body url.Values
	for k, vs := range sent.Body {
		if was, ok := old.Body[k]; len(vs) == 0 || vs[0] == "" || !ok || strings.Join(was, "") != "" {
			continue
		}
		if body == nil {
			body = maps.Clone(old.Body)
		}
		body[k] = slices.Clone(vs)
	}
	if body == nil {
		return old.Body
	}
	return body
}

// Records' own paths: a position where five or more paths with the same
// prefix differ by what names a record (/books/12, /books/book-12) holds a
// record's name, and the same input under each record is one route's,
// tested on a few. Words alone are pages of their own, however many there
// are and though they share an input (/api/users?q=, /api/orders?q=): each
// has its own code. Words joined by hyphens may be either (/posts/my-trip,
// /reports/sales-summary), and are records from twenty.
const (
	recordChildren = 5
	slugChildren   = 20
	perRouteKept   = 3
)

// recordName is a path segment that names a record: it holds a digit (an ID,
// a date, a numbered slug), or a marker of the scan's own records.
// recordSlug is one that may: words joined together. pageFile is a file
// that runs, a page whatever its name.
var (
	recordName = regexp.MustCompile(`\d|yw[a-z]{6,}`)
	recordSlug = regexp.MustCompile(`[-_+]|%20`)
	pageFile   = regexp.MustCompile(`(?i)\.(?:php\d?|aspx?|ashx|asmx|jspx?|jsf|do|action|cgi|pl|py|rb|cfm|html?|json|xml)$`)
	apiVersion = regexp.MustCompile(`(?i)^v\d+(?:\.\d+)*$`)
)

// recordKind is how a path segment reads: 2 a record's name, 1 perhaps
// one, 0 a page's.
func recordKind(seg string) int {
	switch {
	case pageFile.MatchString(seg), apiVersion.MatchString(seg):
		return 0
	case recordName.MatchString(seg):
		return 2
	case recordSlug.MatchString(seg):
		return 1
	}
	return 0
}

// perRoute keeps, of the points on records' own paths, perRouteKept a
// route: a wiki of fifty books (BookStack's, a scan's own among them) has
// each book's forms and links, the same inputs fifty times.
func perRoute(pts []inject.Point) []inject.Point {
	segsOf := map[string][]string{}
	var paths []string
	for _, p := range pts {
		ep := p.URL.EscapedPath()
		if _, ok := segsOf[ep]; !ok {
			segsOf[ep] = strings.Split(ep, "/")
			paths = append(paths, ep)
		}
	}
	gen := map[string][]string{}
	maxLen := 0
	for _, ep := range paths {
		gen[ep] = slices.Clone(segsOf[ep])
		maxLen = max(maxLen, len(segsOf[ep]))
	}
	// Left to right, a position's prefix taken as generalized so far: the
	// chapters of every book are children of /books/{}/chapter. The first
	// segment stays: the site's sections aren't records.
	for i := 2; i < maxLen; i++ {
		children := map[string]map[string]bool{} // what may name records
		ids := map[string]map[string]bool{}      // what does
		for _, ep := range paths {
			g := gen[ep]
			if len(g) <= i || recordKind(g[i]) == 0 {
				continue
			}
			k := strings.Join(g[:i], "/")
			if children[k] == nil {
				children[k], ids[k] = map[string]bool{}, map[string]bool{}
			}
			children[k][g[i]] = true
			if recordKind(g[i]) == 2 {
				ids[k][g[i]] = true
			}
		}
		for _, ep := range paths {
			g := gen[ep]
			if len(g) <= i {
				continue
			}
			kind, k := recordKind(g[i]), strings.Join(g[:i], "/")
			if (kind == 2 && len(ids[k]) >= recordChildren) || (kind > 0 && len(children[k]) >= slugChildren) {
				g[i] = "{}"
			}
		}
	}
	// A route's records show the same inputs; different pages under one
	// section (the settings' users, audit log, roles) show different ones,
	// and stay apart however many there are.
	shape := map[string][]string{}
	for _, p := range pts {
		ep := p.URL.EscapedPath()
		shape[ep] = append(shape[ep], strings.ToUpper(p.Method)+" "+string(p.Location)+" "+indexedField.ReplaceAllString(p.Name, "[]"))
	}
	for ep, names := range shape {
		slices.Sort(names)
		shape[ep] = slices.Compact(names)
	}
	kept := map[string]int{}
	out := pts[:0:0]
	for _, p := range pts {
		g := gen[p.URL.EscapedPath()]
		if slices.Equal(g, segsOf[p.URL.EscapedPath()]) {
			out = append(out, p) // no record in its path
			continue
		}
		k := strings.Join([]string{strings.ToUpper(p.Method), p.URL.Host + strings.Join(g, "/"), string(p.Location),
			indexedField.ReplaceAllString(p.Name, "[]"), strings.Join(shape[p.URL.EscapedPath()], ",")}, "|")
		if kept[k] < perRouteKept {
			kept[k]++
			out = append(out, p)
		}
	}
	return out
}

// indexedField is an array field's index (tags[0][name], tags[1][name]).
var indexedField = regexp.MustCompile(`\[\d+\]`)

// TargetDir is the directory of the target's path, ending in "/": "/" for
// https://example.com/, "/app/" for https://example.com/app/ and
// https://example.com/app/index.php. A scan of a path is a scan of that
// application: the crawl stays under it, and known-file probes include it.
func TargetDir(env *engine.Env) string {
	p := env.Target.Path
	if p == "" {
		return "/"
	}
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[:i+1]
	}
	return "/"
}

// UnderTarget reports whether u is on the target's origin and under its
// directory (TargetDir).
func UnderTarget(env *engine.Env, u *url.URL) bool {
	if !strings.EqualFold(u.Scheme, env.Target.Scheme) || !strings.EqualFold(u.Host, env.Target.Host) {
		return false
	}
	dir := TargetDir(env)
	p := u.Path
	if p == "" {
		p = "/"
	}
	return dir == "/" || strings.HasPrefix(p, dir) || p+"/" == dir
}

// ownSignInName reports whether a point that writes holds the scan's own
// sign-in name (--login-user): its account's email or username, in a form
// that saves it. A payload there renames the account the scan signs in
// as (nopCommerce's /customer/info made scan@example.comyw3tqk18), and it
// can't sign in again. --destructive tests it.
func ownSignInName(env *engine.Env, p inject.Point) bool {
	l := env.Settings.Auth.Primary()
	if l.User() == "" || env.Settings.Destructive || p.Idempotent() {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(p.Value), strings.TrimSpace(l.User()))
}

// OAuthFlow is an authorization request a client sends browsers to, where
// it was seen, how a browser starts it, and the provider's token
// endpoint (from its metadata), if known.
type OAuthFlow struct {
	Authorize     *url.URL
	ClientID      string
	RedirectURI   string
	Start         string // a URL that starts the flow when loaded (an entry point, or the request itself)
	TokenEndpoint string
}
