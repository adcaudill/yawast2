package web

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(URLs{}) }

const (
	rulePasswordURL  = "auth.password.in-url"
	ruleSessionURL   = "auth.session.in-url"
	ruleSensitiveURL = "http.content.sensitive-url"
	ruleCardCodeURL  = "http.content.card-security-code"
)

// maxURLFindings bounds the findings of each rule.
const maxURLFindings = 20

// URLs finds secrets the site puts in URLs, where they're kept in browser
// history, server and proxy logs, and analytics, and sent to other sites
// in the Referer header: passwords (a sign-in form submitted with GET, a
// password parameter in a link, or the password itself in a URL the
// browser went to signing in), session IDs (a value of one of the site's
// session cookies, the usual session parameters, ASP.NET's cookieless
// sessions), and tokens, API keys, JSON Web Tokens, email addresses, and
// card numbers.
//
// The URLs are those the site gives: its pages' links and resources,
// redirects, the URLs the crawl followed, and the requests its scripts
// made; the query the target was given with is the user's, not the site's.
// Named parameters count only on the site itself (another site's API key
// in a script URL is that site's design), but a session ID goes nowhere
// else.
type URLs struct{}

func (URLs) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.urls",
		Name: "Sensitive data in URLs",
		Description: "Finds passwords (sign-in forms submitted with GET, and passwords in URLs), session IDs, and tokens, " +
			"keys, email addresses, and card numbers in the URLs the site links to, redirects to, and requests.",
		Phase:         engine.PhaseFinal, // after discovery.render, which records its scripts' requests
		Intrusiveness: engine.Passive,
		Tags:          []string{"content", "auth", "session", "disclosure"},
		Rules:         []string{rulePasswordURL, ruleSessionURL, ruleSensitiveURL, ruleCardCodeURL},
	}
}

// siteURL is a URL the site gave, and where.
type siteURL struct {
	u   *url.URL
	at  *httpx.Exchange // the page it was found on (nil for a script's request)
	how string          // "link", "redirect", "requested", "script request"
}

func (URLs) Run(ctx context.Context, env *engine.Env) error {
	u := &urlScan{env: env, count: map[string]int{}, seen: map[string]bool{},
		sessions: sessionCookies(env), userQuery: env.Target.Query()}
	u.passwordURLs() // first: seen signing in, it is certain
	u.passwordForms()
	for _, s := range u.collect() {
		if err := ctx.Err(); err != nil {
			return err
		}
		u.inspect(s)
	}
	return nil
}

type urlScan struct {
	env       *engine.Env
	count     map[string]int
	seen      map[string]bool
	sessions  map[string]string // session cookie values (16+ characters) to their names
	userQuery url.Values
}

func (s *urlScan) emit(f finding.Finding) {
	k := f.RuleID + "|" + f.Location.URL + "|" + f.Location.Parameter + "|" + f.Key
	if s.seen[k] || s.count[f.RuleID] >= maxURLFindings {
		return
	}
	s.seen[k] = true
	s.count[f.RuleID]++
	s.env.Emit(f)
}

// passwordForms reports forms with a password input that the browser
// submits with GET: the method set to GET, or no method and an action (a
// form with neither is usually submitted by a script).
func (s *urlScan) passwordForms() {
	for _, f := range engine.Slice(s.env.KB, facts.Forms) {
		if f.Form.Method != http.MethodGet || (!f.Form.MethodSet && !f.Form.ActionSet) {
			continue
		}
		i := slices.IndexFunc(f.Form.Fields, func(fl htmlx.Field) bool { return fl.Type == "password" })
		if i < 0 {
			continue
		}
		conf := finding.ConfidenceCertain
		method := `method="get"`
		if !f.Form.MethodSet {
			conf, method = finding.ConfidenceFirm, "no method (GET)"
		}
		ex := pageAt(s.env, f.Page)
		var ev finding.Evidence
		if ex != nil {
			ev = ex.Evidence()
		}
		ev.Highlight = f.Form.Fields[i].Name
		ev.Data = map[string]string{"found_by": "form", "form_page": f.Page.String(), "method": method,
			"action": f.Form.Action.String(), "parameter": f.Form.Fields[i].Name}
		s.emit(finding.Finding{
			RuleID: rulePasswordURL, Confidence: conf, Evidence: ev,
			Location: finding.Location{URL: bare(f.Form.Action), Method: http.MethodGet, Parameter: f.Form.Fields[i].Name, ParameterIn: "query"},
		})
	}
}

// passwordURLs reports the URLs a browser put a password in, signing in.
func (s *urlScan) passwordURLs() {
	for _, p := range engine.Slice(s.env.KB, facts.PasswordURLs) {
		var ev finding.Evidence
		ev.Data = map[string]string{"form_page": p.Page.String(), "parameter": p.Param}
		method := p.Method
		if p.Request {
			ev.Data["found_by"] = "signing in sent it"
			ev.Request = &finding.HTTPMessage{Method: p.Method, URL: redactParam(p.URL, p.Param)}
		} else {
			ev.Data["found_by"] = "signing in led to it"
			ev.Data["landing_page"] = redactParam(p.URL, p.Param)
			method = http.MethodGet
		}
		s.emit(finding.Finding{
			RuleID: rulePasswordURL, Confidence: finding.ConfidenceCertain, Evidence: ev,
			Location: finding.Location{URL: bare(p.URL), Method: method, Parameter: p.Param, ParameterIn: "query"},
		})
	}
}

// collect gathers the URLs the site gave.
func (s *urlScan) collect() []siteURL {
	var out []siteURL
	for _, ex := range pages(s.env) {
		out = append(out, siteURL{ex.Request.URL, ex, "requested"})
		if loc := ex.Response.Header.Get("Location"); loc != "" {
			if u, err := ex.Request.URL.Parse(loc); err == nil {
				out = append(out, siteURL{u, ex, "redirect"})
			}
		}
		if isHTML(ex) {
			links, forms := htmlx.ParseLinks(ex.Request.URL, ex.Body)
			for _, l := range links {
				out = append(out, siteURL{l.URL, ex, "link"})
			}
			for _, f := range forms {
				if f.ActionSet {
					out = append(out, siteURL{f.Action, ex, "form action"})
				}
			}
		}
	}
	for _, r := range engine.Slice(s.env.KB, facts.APIRequests) {
		if u, err := url.Parse(r.URL); err == nil {
			out = append(out, siteURL{u, nil, "script request"})
		}
	}
	return out
}

// inspect reports the secrets in one URL's query, path parameters
// (;jsessionid=), and path (ASP.NET's /(S(...))/).
func (s *urlScan) inspect(su siteURL) {
	u := su.u
	if u.Scheme != "http" && u.Scheme != "https" {
		return
	}
	onSite := sameSiteHost(u.Hostname(), s.env.Target.Hostname())
	if m := cookieless.FindStringSubmatch(u.EscapedPath()); m != nil && onSite {
		s.report(su, ruleSessionURL, finding.ConfidenceCertain, "ASP.NET cookieless session", "("+m[1]+"(…))", "path", m[2], nil)
	}
	for _, p := range urlParams(u) {
		if p.in == "query" && slices.Contains(s.userQuery[p.name], p.value) {
			continue // given with the target
		}
		if name, ok := s.sessions[p.value]; ok {
			s.report(su, ruleSessionURL, finding.ConfidenceCertain, "session cookie", p.name, p.in, p.value,
				map[string]string{"cookie": name})
			continue
		}
		if !onSite {
			continue
		}
		switch kind, conf := classify(p.name, p.value); kind {
		case "":
		case "session ID":
			s.report(su, ruleSessionURL, conf, kind, p.name, p.in, p.value, nil)
		case "password":
			s.report(su, rulePasswordURL, conf, kind, p.name, p.in, p.value, nil)
		case "card security code":
			s.report(su, ruleCardCodeURL, conf, kind, p.name, p.in, p.value, nil)
		default:
			s.report(su, ruleSensitiveURL, conf, kind, p.name, p.in, p.value, nil)
		}
	}
}

func (s *urlScan) report(su siteURL, rule string, conf finding.Confidence, kind, param, in, value string, extra map[string]string) {
	var ev finding.Evidence
	if su.at != nil {
		ev = su.at.Evidence()
		ev.Highlight = param + "=" + value
		if in == "path" && strings.HasPrefix(param, "(") {
			ev.Highlight = value
		}
		if rule == ruleCardCodeURL {
			ev.Highlight = param + "=" + mask(value)
		}
	}
	data := map[string]string{"kind": kind, "found_by": su.how, "parameter": param, "value": mask(value)}
	if su.at != nil && su.how != "requested" {
		data["page"] = su.at.Request.URL.String()
	}
	if rule == ruleSensitiveURL || rule == ruleSessionURL {
		// Where the page itself sends its full URL to other sites.
		if ex := pageAt(s.env, su.u); ex != nil && isHTML(ex) {
			if leak := refererLeak(ex); leak != nil {
				data["referer_sent_to"] = leak["hosts"]
			}
		}
	}
	for k, v := range extra {
		data[k] = v
	}
	ev.Data = data
	s.emit(finding.Finding{
		RuleID: rule, Confidence: conf, Key: kind, Evidence: ev,
		Location: finding.Location{URL: bare(su.u), Method: http.MethodGet, Parameter: param, ParameterIn: in},
	})
}

// urlParam is a parameter in a URL's query or path (;name=value).
type urlParam struct{ name, value, in string }

func urlParams(u *url.URL) []urlParam {
	var out []urlParam
	for _, seg := range strings.Split(u.EscapedPath(), "/") {
		_, params, ok := strings.Cut(seg, ";")
		if !ok {
			continue
		}
		for _, kv := range strings.Split(params, ";") {
			if k, v, ok := strings.Cut(kv, "="); ok && v != "" {
				k, _ = url.PathUnescape(k)
				v, _ = url.PathUnescape(v)
				out = append(out, urlParam{k, v, "path"})
			}
		}
	}
	q := u.Query()
	names := make([]string, 0, len(q))
	for k := range q {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, k := range names {
		for _, v := range q[k] {
			if v != "" {
				out = append(out, urlParam{k, v, "query"})
			}
		}
	}
	return out
}

var (
	// cookieless is ASP.NET's cookieless session (S), forms
	// authentication ticket (F), or anonymous ID (A) in the path.
	cookieless = regexp.MustCompile(`/\(([SFA])\(([A-Za-z0-9_-]{20,})\)\)`)

	// sessionParam names the usual session parameters (Java, PHP, classic
	// ASP, ASP.NET, ColdFusion, osCommerce, Zen Cart, and generic ones).
	sessionParam = regexp.MustCompile(`(?i)^(?:jsessionid|phpsessid|aspsessionid[a-z]{8}|asp\.net_sessionid|cftoken|` +
		`oscsid|zenid|sessionid|session_id|sessid|sess_id|sid)$`)
	// passwordParam names password parameters, not those about passwords
	// (reset_password=1, show_password).
	passwordParam = regexp.MustCompile(`(?i)(?:^|[_.\-\[])(?:pass|passwd|password|passwort|pwd|passphrase)(?:$|[_.\-\]])`)
	notPassword   = regexp.MustCompile(`(?i)reset|forgot|lost|recover|show|hide|strength|policy|rule|expir|length|min|max|require|change|hint|type`)
	// tokenParam names parameters that carry credentials. Not a bare
	// "token": a password reset or email confirmation link needs one, and
	// is single-use (http.content.referer-leak reports a page that sends it
	// to other sites).
	tokenParam = regexp.MustCompile(`(?i)^(?:access[_-]?token|id[_-]?token|refresh[_-]?token|auth[_-]?token|bearer|` +
		`api[_-]?key|access[_-]?key|secret|client[_-]?secret|private[_-]?token|session[_-]?token|jwt)$`)
	csrfParam = regexp.MustCompile(`(?i)^(?:_token|csrf[_-]?token|_csrf|csrfmiddlewaretoken|authenticity_token|xsrf[_-]?token|__requestverificationtoken)$`)
	cardParam = regexp.MustCompile(`(?i)card[_-]?(?:num|number|no)$|^cc(?:[_-]?(?:num|number))?$|^ccn$|^pan$|credit[_-]?card`)
	// cardCodeParam names a card security code (CVV2, CVC2, CID).
	cardCodeParam = regexp.MustCompile(`(?i)^(?:cvv2?|cvc2?|csc|cvn|cc[_-]?cvv|card[_-]?(?:code|cvv|cvc|security[_-]?code|verification(?:[_-]?(?:value|code))?)|security[_-]?code|sec[_-]?code)$`)
	cardCode      = regexp.MustCompile(`^\d{3,4}$`)

	jwtValue   = regexp.MustCompile(`^eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$`)
	emailValue = regexp.MustCompile(`^[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+\.)+[A-Za-z]{2,}$`)
	cardValue  = regexp.MustCompile(`^\d{13,19}$`)
	// generatedValue is a value that looks generated: 16 or more URL-safe
	// characters, including a digit.
	generatedValue = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]{16,}$`)
	hexValue       = regexp.MustCompile(`^[A-Fa-f0-9]{16,}$`)
	flagValue      = regexp.MustCompile(`(?i)^(?:true|false|yes|no|on|off|null|undefined|none|0|1|-1)$`)
)

// classify says what a parameter holds, if it's a secret, and how sure.
func classify(name, value string) (string, finding.Confidence) {
	generated := generatedValue.MatchString(value) && strings.ContainsAny(value, "0123456789")
	switch {
	case jwtValue.MatchString(value):
		return "JSON Web Token", finding.ConfidenceCertain
	case sessionParam.MatchString(name):
		if strings.EqualFold(name, "sid") && !hexValue.MatchString(value) {
			return "", 0 // too common a name: only a long hex value
		}
		if generated || hexValue.MatchString(value) {
			return "session ID", finding.ConfidenceFirm
		}
	case passwordParam.MatchString(name) && !notPassword.MatchString(name):
		if len(value) >= 4 && !flagValue.MatchString(value) {
			return "password", finding.ConfidenceFirm
		}
	case csrfParam.MatchString(name):
		if len(value) >= 16 {
			return "CSRF token", finding.ConfidenceFirm
		}
	case tokenParam.MatchString(name):
		if generated {
			return "token or key", finding.ConfidenceFirm
		}
	case cardParam.MatchString(name) && cardValue.MatchString(value) && luhn(value):
		return "card number", finding.ConfidenceFirm
	case cardCodeParam.MatchString(name) && cardCode.MatchString(value):
		return "card security code", finding.ConfidenceFirm
	}
	if emailValue.MatchString(value) && !exampleDomain(value) {
		return "email address", finding.ConfidenceFirm
	}
	return "", 0
}

// exampleDomain recognizes the reserved example domains (RFC 2606), which
// yawast's own probes use.
func exampleDomain(email string) bool {
	_, domain, _ := strings.Cut(strings.ToLower(email), "@")
	for _, d := range []string{"example.com", "example.net", "example.org", "example", "test", "invalid", "localhost"} {
		if domain == d || strings.HasSuffix(domain, "."+d) {
			return true
		}
	}
	return false
}

// luhn reports whether a number passes the Luhn check card numbers carry.
func luhn(digits string) bool {
	sum, double := 0, false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if double {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

// sessionCookies maps the values of the site's session cookies (as their
// names say: session, sid, auth, token, ...; not CSRF or analytics), 16
// characters or longer, to their names: the cookies its pages set, and the
// scan's signed-in session.
func sessionCookies(env *engine.Env) map[string]string {
	out := map[string]string{}
	add := func(name, value string) {
		if len(value) >= 16 && sessionCookieName.MatchString(name) && !notSessionCookie.MatchString(name) {
			out[value] = name
		}
	}
	for _, ex := range pages(env) {
		for _, c := range ex.Response.Cookies() {
			add(c.Name, c.Value)
		}
	}
	if info, ok := engine.Get(env.KB, facts.Session); ok {
		for _, part := range strings.Split(info.Cookie, ";") {
			if k, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
				add(k, v)
			}
		}
	}
	return out
}

var (
	sessionCookieName = regexp.MustCompile(`(?i)sess|sid|auth|token|jwt|login|remember|identity`)
	notSessionCookie  = regexp.MustCompile(`(?i)csrf|xsrf|antiforgery|^_ga|^_gid|^_fb|^__utm`)
)

// pageAt is the collected page at u (its path and query), or nil.
func pageAt(env *engine.Env, u *url.URL) *httpx.Exchange {
	for _, ex := range pages(env) {
		r := ex.Request.URL
		if r.Host == u.Host && r.Path == u.Path && r.RawQuery == u.RawQuery {
			return ex
		}
	}
	return nil
}

// bare is u without its query, fragment, path parameters, and cookieless
// session: a finding's location, without the secret (and the same from
// one session to the next).
func bare(u *url.URL) string {
	c := *u
	c.RawQuery, c.Fragment, c.RawFragment = "", "", ""
	segs := strings.Split(cookieless.ReplaceAllString(u.EscapedPath(), ""), "/")
	for i, seg := range segs {
		segs[i], _, _ = strings.Cut(seg, ";")
	}
	if p, err := url.PathUnescape(strings.Join(segs, "/")); err == nil {
		c.Path, c.RawPath = p, ""
	}
	return c.String()
}

// redactParam is u with param's value replaced.
func redactParam(u *url.URL, param string) string {
	c := *u
	q := c.Query()
	q.Set(param, "[password]")
	c.RawQuery = q.Encode()
	return c.String()
}

// mask shows the start of a secret and its length.
func mask(v string) string {
	if len(v) <= 8 {
		return strings.Repeat("*", len(v))
	}
	return v[:4] + "… (" + strconv.Itoa(len(v)) + " characters)"
}
