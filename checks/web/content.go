package web

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/internal/inject"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Content{}) }

const (
	ruleMixedContent   = "http.content.mixed-content"
	ruleInsecureLink   = "http.content.insecure-link"
	ruleInsecureForm   = "http.content.insecure-form"
	rulePasswordShown  = "http.content.password-shown" //nolint:gosec // a rule ID, not a credential
	ruleObsoletePlugin = "http.content.obsolete-plugin"
	ruleGetStateChange = "http.csrf.get-state-change"
	ruleSecretField    = "http.content.secret-field"
	ruleDefaultPage    = "http.content.default-page"
	ruleSRIMissing     = "http.content.sri-missing"
	ruleInternalIP     = "http.content.internal-ip"
	ruleRefererLeak    = "http.content.referer-leak"
)

// ipv4Pattern finds dotted quads not embedded in longer dotted numbers
// (such as version strings like 1.10.0.1.2).
var ipv4Pattern = regexp.MustCompile(`(?:^|[^\d.])((?:\d{1,3}\.){3}\d{1,3})(?:$|[^\d.]|\.[^\d])`)

// Content analyzes collected pages for mixed content, forms that submit over
// plain HTTP, cross-origin scripts without Subresource Integrity, internal
// IP addresses, pages whose full URL (query string included) goes to
// other sites in the Referer header, and payment card numbers in pages
// (15 or 16 digits that pass the Luhn check and start as a real card does;
// providers' test numbers left out, and every number masked to its last
// four digits in the evidence).
type Content struct{}

func (Content) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.content",
		Name: "Page content",
		Description: "Finds HTTPS pages that load resources or submit forms over HTTP, cross-origin scripts " +
			"without Subresource Integrity, private IP addresses in responses, pages whose referrer policy " +
			"sends their full URL, query string included, to other sites, payment card numbers in pages, and password " +
			"fields that show what's typed, and Flash, Silverlight, Java applets, or ActiveX controls in pages.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Passive,
		Tags:          []string{"content"},
		Rules: []string{ruleMixedContent, ruleInsecureForm, ruleInsecureLink, ruleSRIMissing, ruleInternalIP, ruleRefererLeak,
			ruleCardNumber, rulePasswordShown, ruleObsoletePlugin, ruleGetStateChange, ruleSecretField, ruleDefaultPage},
	}
}

func (Content) Run(_ context.Context, env *engine.Env) error {
	seen := map[string]bool{}
	once := func(k string) bool {
		if seen[k] {
			return false
		}
		seen[k] = true
		return true
	}
	emit := func(ex *httpx.Exchange, rule, key, highlight string, data map[string]string) {
		ev := ex.Evidence()
		ev.Highlight = highlight
		ev.Data = data
		env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceCertain, Location: location(ex), Key: key, Evidence: ev})
	}

	targetIP := net.ParseIP(env.Target.Hostname())
	own := localAddresses()
	// Links from HTTPS pages to the site over plain HTTP, reported once.
	var insecure []string
	var insecureAt *httpx.Exchange
	defer func() {
		if insecureAt != nil {
			emit(insecureAt, ruleInsecureLink, "", insecure[0], map[string]string{
				"links": strings.Join(insecure, ", "), "count": strconv.Itoa(len(insecure)),
			})
		}
	}()
	for _, ex := range pages(env) {
		page := ex.Request.URL
		https := strings.EqualFold(page.Scheme, "https")

		if isHTML(ex) {
			for _, r := range htmlx.Resources(page, ex.Body) {
				switch {
				case https && r.Tag == "form" && r.URL.Scheme == "http":
					if once(ruleInsecureForm + "|" + page.Path + "|" + r.URL.String()) {
						emit(ex, ruleInsecureForm, r.URL.String(), `action="`+r.URL.String()+`"`, nil)
					}
				case https && r.Tag != "form" && r.URL.Scheme == "http":
					if once(ruleMixedContent + "|" + page.Path + "|" + r.URL.String()) {
						kind := "passive"
						if r.Active() {
							kind = "active"
						}
						emit(ex, ruleMixedContent, r.URL.String(), r.Attr+`="`+r.URL.String()+`"`,
							map[string]string{"element": r.Tag, "kind": kind})
					}
				}
				// Payment providers' scripts aside: they change them without
				// notice and say not to pin them.
				if r.Tag == "script" && r.Integrity == "" && r.URL.Host != "" && !strings.EqualFold(r.URL.Host, page.Host) &&
					!paymentProvider(r.URL.Hostname()) && once(ruleSRIMissing+"|"+r.URL.String()) {
					emit(ex, ruleSRIMissing, r.URL.String(), `<script src="`+r.URL.String()+`">`, nil)
				}
			}
		}

		if strings.Contains(strings.ToLower(ex.Response.Header.Get("Content-Type")), "json") && once(ruleSecretField+"|"+page.Path) {
			if fields := secretFields(ex.Body); len(fields) > 0 {
				ev := ex.Evidence()
				ev.Highlight = fields[0]
				ev.Data = map[string]string{"fields": strings.Join(fields, ", ")}
				// The values are secrets: masked in the response kept.
				if ev.Response != nil {
					ev.Response.Body = maskSecretFields(ev.Response.Body)
				}
				env.Emit(finding.Finding{RuleID: ruleSecretField, Confidence: finding.ConfidenceFirm, Location: location(ex),
					Key: page.Path, Evidence: ev})
			}
		}

		if isHTML(ex) && ex.Response.StatusCode == http.StatusOK && once(ruleDefaultPage+"|"+page.Host) {
			if product := defaultPage(ex.Body); product != "" {
				ev := ex.Evidence()
				ev.Data = map[string]string{"product": product}
				env.Emit(finding.Finding{RuleID: ruleDefaultPage, Confidence: finding.ConfidenceFirm, Location: location(ex),
					Key: page.Path, Evidence: ev})
			} else {
				delete(seen, ruleDefaultPage+"|"+page.Host) // keep looking on the host's other pages
			}
		}

		if isHTML(ex) && once(ruleObsoletePlugin+"|"+page.Path) {
			if tech, match := obsoletePlugin(ex.Body); tech != "" {
				ev := ex.Evidence()
				ev.Highlight = match
				ev.Data = map[string]string{"technology": tech}
				env.Emit(finding.Finding{RuleID: ruleObsoletePlugin, Confidence: finding.ConfidenceFirm, Location: location(ex),
					Key: page.Path, Evidence: ev})
			}
		}

		if isHTML(ex) {
			_, forms := htmlx.Parse(page, ex.Body)
			for _, f := range forms {
				// A form that changes something, sent with GET: its request
				// is a link, which any page, image, or prefetch can make.
				if f.Method == http.MethodGet && f.Action != nil {
					// One with an anti-forgery token (WordPress's bulk actions,
					// their _wpnonce) can't be sent by another site.
					if h := inject.FormHazard(f); h.Found() && !h.SignOut && !hasToken(f) && once(ruleGetStateChange+"|"+f.Action.Path) {
						ev := ex.Evidence()
						ev.Highlight = h.Word
						ev.Data = map[string]string{"action": f.Action.String(), "looks_like": h.String()}
						env.Emit(finding.Finding{RuleID: ruleGetStateChange, Confidence: finding.ConfidenceTentative,
							Location: finding.Location{URL: f.Action.String(), Method: http.MethodGet}, Key: f.Action.Path, Evidence: ev})
					}
				}
				for _, fl := range f.Fields {
					if passwordShown(fl) && once(rulePasswordShown+"|"+page.Path+"|"+fl.Name) {
						conf := finding.ConfidenceFirm
						// Masked by CSS (-webkit-text-security) instead of
						// by the field's type: shown to assistive tools and
						// copyable, but not on screen.
						if bytes.Contains(ex.Body, []byte("text-security")) {
							conf = finding.ConfidenceTentative
						}
						ev := ex.Evidence()
						ev.Highlight = `name="` + fl.Name + `"`
						ev.Data = map[string]string{"field": fl.Name, "type": fl.Type, "autocomplete": fl.Autocomplete}
						env.Emit(finding.Finding{RuleID: rulePasswordShown, Confidence: conf, Location: finding.Location{
							URL: page.String(), Method: http.MethodGet, Parameter: fl.Name, ParameterIn: "form"},
							Key: page.Path + "|" + fl.Name, Evidence: ev})
					}
				}
			}
		}

		if https && isHTML(ex) {
			links, _ := htmlx.ParseLinks(page, ex.Body)
			for _, l := range links {
				if l.Anchor && l.URL.Scheme == "http" && sameSiteHost(l.URL.Hostname(), page.Hostname()) && once(ruleInsecureLink+"|"+l.URL.String()) &&
					len(insecure) < maxInsecureLinks {
					insecure = append(insecure, l.URL.String())
					if insecureAt == nil {
						insecureAt = ex
					}
				}
			}
		}

		if isHTML(ex) && page.RawQuery != "" && once(ruleRefererLeak+"|"+page.Path) {
			if data := refererLeak(ex); data != nil {
				emit(ex, ruleRefererLeak, page.Path, data["policy"], data)
			}
		}

		// Internal addresses in headers and body, each reported once: not in
		// a product's manual, and not the scanner's own (a page echoing the
		// requester's address, scanned from inside the network).
		if productDocs(ex) {
			continue
		}
		text := responseText(ex)
		if textual(ex) && once(ruleCardNumber+"|"+page.Path) {
			if cards := cardNumbers(codeBlocks.ReplaceAllString(text, " ")); len(cards) > 0 {
				emitCards(env, ex, cards)
			}
		}
		// Examples in code (a page's <pre> and <code>) aren't the site's.
		// Nor are an icon's path data's numbers (Gitea's octicons:
		// d="m10.2.2.5-.3c...").
		for _, ip := range privateIPs(svgData.ReplaceAllString(codeBlocks.ReplaceAllString(text, " "), " "), targetIP) {
			if own[ip.String()] {
				continue
			}
			// An example beside other examples (a JSON Schema sample
			// generator's "ipv4": "192.168.0.1", next to www.example.com).
			context := around(text, ip.String())
			if strings.Contains(strings.ToLower(context), "example") {
				continue
			}
			if once(ruleInternalIP + "|" + ip.String()) {
				emit(ex, ruleInternalIP, ip.String(), ip.String(), map[string]string{"context": context})
			}
		}
	}
	return nil
}

// codeBlocks are a page's <pre> and <code> elements.
// svgData is an inline SVG, or the drawing attributes of one's elements:
// numbers that read like dotted addresses.
var svgData = regexp.MustCompile(`(?is)<svg[\s>].*?</svg>|\s(?:d|points|viewBox|transform)\s*=\s*"[^"]*"`)

var codeBlocks = regexp.MustCompile(`(?is)<pre[\s>].*?</pre>|<code[\s>].*?</code>`)

// responseText is a response's headers and body, for searching.
func responseText(ex *httpx.Exchange) string {
	var text strings.Builder
	for k, vs := range ex.Response.Header {
		for _, v := range vs {
			text.WriteString(k + ": " + v + "\n")
		}
	}
	text.Write(ex.Body)
	return text.String()
}

// privateIPs returns the distinct private IPv4 addresses in text, excluding
// the target itself and, when the target is on a private network, its
// neighbors (which are not a disclosure).
func privateIPs(text string, target net.IP) []net.IP {
	var out []net.IP
	for _, m := range ipv4Pattern.FindAllStringSubmatch(text, -1) {
		ip := net.ParseIP(m[1])
		if ip == nil || !ip.IsPrivate() || ip.Equal(target) {
			continue
		}
		if target != nil && target.IsPrivate() && sameNet(ip, target) {
			continue
		}
		dup := false
		for _, o := range out {
			dup = dup || o.Equal(ip)
		}
		if !dup {
			out = append(out, ip)
		}
	}
	return out
}

func sameNet(a, b net.IP) bool {
	for _, cidr := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
		_, n, _ := net.ParseCIDR(cidr)
		if n.Contains(a) && n.Contains(b) {
			return true
		}
	}
	return false
}

// maxLeakHosts bounds the hosts listed in a Referer leak finding.
const maxLeakHosts = 5

// refererLeak reports whether a page with a query string sends its full URL
// to other origins: the elements that load from or link to them, under the
// effective referrer policy (the element's own, then the page's <meta>,
// then the Referrer-Policy header, then the browsers' default,
// strict-origin-when-cross-origin, which sends only the origin). It returns
// the evidence data, or nil.
func refererLeak(ex *httpx.Exchange) map[string]string {
	page := ex.Request.URL
	meta, refs := htmlx.References(page, ex.Body)
	pagePolicy, source := lastPolicy(ex.Response.Header.Values("Referrer-Policy")), "Referrer-Policy header"
	if meta != "" && validPolicy(meta) {
		pagePolicy, source = meta, "<meta name=referrer>"
	}
	var hosts []string
	policy := ""
	for _, r := range refs {
		if strings.EqualFold(r.URL.Scheme, page.Scheme) && strings.EqualFold(r.URL.Host, page.Host) {
			continue // same origin
		}
		p := pagePolicy
		if r.Policy != "" && validPolicy(r.Policy) {
			p = r.Policy
		}
		if !sendsFullURL(p, page, r.URL) {
			continue
		}
		policy = p
		if !slices.Contains(hosts, r.URL.Host) {
			hosts = append(hosts, r.URL.Host)
		}
	}
	if len(hosts) == 0 {
		return nil
	}
	q, _ := url.ParseQuery(page.RawQuery)
	names := make([]string, 0, len(q))
	for k := range q {
		names = append(names, k)
	}
	slices.Sort(names)
	return map[string]string{"policy": policy, "policy_from": source, "parameters": strings.Join(names, ", "),
		"hosts": strings.Join(hosts[:min(len(hosts), maxLeakHosts)], ", ")}
}

// referrerPolicies are the policies browsers recognize.
var referrerPolicies = []string{"no-referrer", "no-referrer-when-downgrade", "same-origin", "origin", "strict-origin",
	"origin-when-cross-origin", "strict-origin-when-cross-origin", "unsafe-url"}

func validPolicy(p string) bool { return slices.Contains(referrerPolicies, p) }

// lastPolicy returns the policy a Referrer-Policy header sets: the last
// value browsers recognize in its comma-separated list, or "".
func lastPolicy(values []string) string {
	p := ""
	for _, v := range values {
		for _, t := range strings.Split(v, ",") {
			if t = strings.ToLower(strings.TrimSpace(t)); validPolicy(t) {
				p = t
			}
		}
	}
	return p
}

// sendsFullURL reports whether policy p sends a page's full URL to a
// cross-origin destination.
func sendsFullURL(p string, page, dest *url.URL) bool {
	switch p {
	case "unsafe-url":
		return true
	case "no-referrer-when-downgrade":
		return !strings.EqualFold(page.Scheme, "https") || !strings.EqualFold(dest.Scheme, "http")
	}
	return false
}

// maxInsecureLinks bounds the links listed.
const maxInsecureLinks = 20

// sameSiteHost reports a host on the site: the same name, its www form, or
// another name on its domain.
func sameSiteHost(a, b string) bool {
	da, err1 := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(a))
	db, err2 := publicsuffix.EffectiveTLDPlusOne(strings.ToLower(b))
	if err1 != nil || err2 != nil {
		return strings.EqualFold(a, b)
	}
	return da == db
}

// around returns the text around the first occurrence of s, on one line,
// for evidence: where in a large page an address appears.
func around(text, s string) string {
	i := strings.Index(text, s)
	if i < 0 {
		return ""
	}
	start, end := max(0, i-60), min(len(text), i+len(s)+60)
	return strings.Join(strings.Fields(text[start:end]), " ")
}

// localAddresses are this machine's own interface addresses.
func localAddresses() map[string]bool {
	out := map[string]bool{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			out[n.IP.String()] = true
		}
	}
	return out
}

// textual reports a response a page's data is in: HTML, JSON, XML, CSV, or
// plain text (not scripts or stylesheets, whose numbers are code).
func textual(ex *httpx.Exchange) bool {
	ct := strings.ToLower(ex.Response.Header.Get("Content-Type"))
	for _, t := range []string{"html", "json", "xml", "csv", "text/plain"} {
		if strings.Contains(ct, t) {
			return true
		}
	}
	return false
}

// emitCards reports the card numbers in a page, each masked to its last
// four digits everywhere in the evidence: the report never holds one.
func emitCards(env *engine.Env, ex *httpx.Exchange, cards []cardHit) {
	ev := ex.Evidence()
	mask := func(s string) string {
		for _, c := range cards {
			s = strings.ReplaceAll(s, c.written, c.masked)
		}
		return s
	}
	if ev.Response != nil {
		ev.Response.Body = mask(ev.Response.Body)
		for k, vs := range ev.Response.Headers {
			for i, v := range vs {
				ev.Response.Headers[k][i] = mask(v)
			}
		}
	}
	var masked, issuers []string
	seenIssuer := map[string]bool{}
	for _, c := range cards {
		if len(masked) < 5 {
			masked = append(masked, c.masked)
		}
		if !seenIssuer[c.issuer] {
			seenIssuer[c.issuer] = true
			issuers = append(issuers, c.issuer)
		}
	}
	ev.Highlight = cards[0].masked
	ev.Data = map[string]string{"count": strconv.Itoa(len(cards)), "issuers": strings.Join(issuers, ", "),
		"numbers": strings.Join(masked, ", ")}
	env.Emit(finding.Finding{RuleID: ruleCardNumber, Confidence: finding.ConfidenceFirm, Location: location(ex),
		Key: ex.Request.URL.Path, Evidence: ev})
}

// passwordWords name a password field (English, German, Spanish,
// Portuguese, French).
var passwordWords = map[string]bool{"password": true, "passwd": true, "pwd": true, "passwort": true, "contrasena": true,
	"senha": true, "motdepasse": true, "passphrase": true}

// notPasswordWords are words that make a password-named field something else:
// a hint, a reset token, the policy, a question.
var notPasswordWords = map[string]bool{"hint": true, "reminder": true, "strength": true, "policy": true, "question": true,
	"less": true, "length": true, "token": true, "forgot": true, "recovery": true, "expires": true, "expiry": true,
	"expire": true, "age": true, "changed": true, "date": true, "show": true, "visible": true, "toggle": true,
	// A policy's settings (OpenProject's password_days_valid,
	// password_count_former_banned, password_min_adhered_rules).
	"days": true, "valid": true, "count": true, "former": true, "banned": true, "min": true, "max": true, "rules": true,
	"adhered": true, "history": true, "lifetime": true,
	// A post's or page's password, shown to its editors to share
	// (WordPress's post_password).
	"post": true}

// passwordShown reports a field that takes a password but shows it: an
// editable text input the page marks as a password (autocomplete
// current-password or new-password), or names one.
func passwordShown(f htmlx.Field) bool {
	if f.ReadOnly || (f.Type != "text" && f.Type != "") {
		return false
	}
	if strings.Contains(f.Autocomplete, "current-password") || strings.Contains(f.Autocomplete, "new-password") {
		return true
	}
	words := strings.FieldsFunc(strings.ToLower(f.Name), func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
	named := len(words) == 1 && words[0] == "pass"
	for _, w := range words {
		if notPasswordWords[w] {
			return false
		}
		named = named || passwordWords[w]
	}
	return named
}

// obsoletePlugins recognize content for browser plug-ins no browser runs
// any more, in a page's markup.
var obsoletePlugins = []struct {
	tech string
	re   *regexp.Regexp
}{
	{"Adobe Flash", regexp.MustCompile(`(?i)<(?:object|embed|param)\b[^>]*(?:application/x-shockwave-flash|application/futuresplash|clsid:d27cdb6e-ae6d-11cf-96b8-444553540000|\.swf(?:["'?#\s]|$))`)},
	{"Microsoft Silverlight", regexp.MustCompile(`(?i)<object\b[^>]*application/x-silverlight`)},
	{"Java applet", regexp.MustCompile(`(?i)<applet\b|<(?:object|embed)\b[^>]*application/x-java-(?:applet|bean)|clsid:8ad9c840-044e-11d1-b3e9-00805f499d93`)},
	{"ActiveX control", regexp.MustCompile(`(?i)<object\b[^>]*\bclassid\s*=\s*["']?clsid:`)},
}

// obsoletePlugin names the first obsolete plug-in a page embeds, and the
// markup that shows it. Scripts and comments don't count: a page that only
// mentions one doesn't use it.
func obsoletePlugin(body []byte) (string, string) {
	page := commentOrScript.ReplaceAll(body, nil)
	for _, p := range obsoletePlugins {
		if m := p.re.Find(page); m != nil {
			if len(m) > 120 {
				m = m[:120]
			}
			return p.tech, string(m)
		}
	}
	return "", ""
}

// commentOrScript is an HTML comment or a script element.
var commentOrScript = regexp.MustCompile(`(?is)<!--.*?-->|<script\b.*?</script\s*>`)

// secretField names JSON fields that hold what no client needs: password
// hashes and salts, one-time password and MFA secrets, private and client
// secrets. (A field named password alone is auth.password-returned's.)
var secretField = regexp.MustCompile(`(?i)^(?:password_?hash|passwd_?hash|hashed_?password|encrypted_?password|pass_?hash|` +
	`salt|password_?salt|otp_?secret|totp_?secret|mfa_?secret|two_?factor_?secret|recovery_?codes|private_?key|` +
	`client_?secret|api_?secret|secret_?key|signing_?key)$`)

// secretFields lists the secret fields a JSON body holds with a value, by
// path ("user.password_hash").
func secretFields(body []byte) []string {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return nil
	}
	var out []string
	var walk func(any, string, int)
	walk = func(v any, at string, depth int) {
		if depth > 8 || len(out) >= 10 {
			return
		}
		switch x := v.(type) {
		case map[string]any:
			for _, k := range slices.Sorted(maps.Keys(x)) {
				p := k
				if at != "" {
					p = at + "." + k
				}
				if s, ok := x[k].(string); ok && secretField.MatchString(k) && len(strings.TrimSpace(s)) >= 4 {
					out = append(out, p)
					continue
				}
				walk(x[k], p, depth+1)
			}
		case []any:
			for i, e := range x {
				if i >= 20 {
					break
				}
				walk(e, at+"[]", depth+1)
			}
		}
	}
	walk(v, "", 0)
	return slices.Compact(out)
}

// secretValue finds a secret field's value in JSON text.
var secretValue = regexp.MustCompile(`(?i)("(?:password_?hash|passwd_?hash|hashed_?password|encrypted_?password|pass_?hash|` +
	`salt|password_?salt|otp_?secret|totp_?secret|mfa_?secret|two_?factor_?secret|private_?key|client_?secret|api_?secret|` +
	`secret_?key|signing_?key)"\s*:\s*")[^"]*(")`)

// maskSecretFields replaces secret fields' values in a JSON body.
func maskSecretFields(body string) string {
	return secretValue.ReplaceAllString(body, "${1}[masked]${2}")
}

// defaultPages recognize the pages web and application servers show
// before anything is deployed.
var defaultPages = []struct {
	product string
	re      *regexp.Regexp
}{
	{"nginx", regexp.MustCompile(`(?i)<title>Welcome to nginx!</title>|Test Page for the Nginx HTTP Server`)},
	{"Apache httpd", regexp.MustCompile(`(?i)<h1>It works!</h1>|Apache2 (?:Ubuntu|Debian) Default Page|Test Page for the (?:Apache HTTP Server|HTTP Server on)`)},
	{"IIS", regexp.MustCompile(`(?i)<title>IIS Windows(?: Server)?</title>|<title>Internet Information Services</title>|iisstart\.png`)},
	{"Apache Tomcat", regexp.MustCompile(`(?i)If you're seeing this, you've successfully installed Tomcat`)},
	{"Microsoft Azure App Service", regexp.MustCompile(`(?i)Your app service is up and running|Hey, App Service developers`)},
	{"Caddy", regexp.MustCompile(`(?i)Caddy works!|Congratulations! Your web server is working`)},
	{"lighttpd", regexp.MustCompile(`(?i)<title>Welcome page</title>[\s\S]{0,400}lighttpd`)},
	{"OpenResty", regexp.MustCompile(`(?i)Welcome to OpenResty!`)},
}

// defaultPage names the server whose default page body is, or "".
func defaultPage(body []byte) string {
	head := body[:min(len(body), 16<<10)]
	for _, d := range defaultPages {
		if d.re.Match(head) {
			return d.product
		}
	}
	return ""
}

// hasToken reports whether a form carries an anti-forgery token.
func hasToken(f htmlx.Form) bool {
	for _, fld := range f.Fields {
		if fld.Type == "hidden" && fld.Value != "" && httpx.AntiForgeryField.MatchString(fld.Name) {
			return true
		}
	}
	return false
}
