package web

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/facts"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() {
	engine.Register(Cookies{})
	engine.Register(LaterCookies{})
}

const (
	ruleCookieSecure       = "http.cookies.secure.missing"
	ruleCookieHTTPOnly     = "http.cookies.httponly.missing"
	ruleCookieSameSite     = "http.cookies.samesite.missing"
	ruleCookieSameSiteNone = "http.cookies.samesite.none"
	ruleCookieNoneInsecure = "http.cookies.samesite.none-insecure"
	ruleCookieSecureHTTP   = "http.cookies.secure.over-http"
	ruleCookieBigIP        = "http.cookies.bigip.ip-disclosure"
	ruleCookieNetScaler    = "http.cookies.netscaler.ip-disclosure"
	ruleCookiePrefix       = "http.cookies.prefix-invalid"
	ruleCookieNoPrefix     = "http.cookies.prefix-missing"
	ruleCookieTooLarge     = "http.cookies.too-large"
	ruleCookieLongLived    = "http.cookies.session-long-lived"
	ruleCookieECB          = "http.cookies.ecb"
	ruleCookieNoPrefixAny  = "http.cookies.prefix-missing-other"
	ruleCookieDomain       = "http.cookies.domain-broad"
	ruleCookieDuplicate    = "http.cookies.duplicate"
	ruleCookiePassword     = "http.cookies.password" //nolint:gosec // a rule ID, not a credential
)

// Cookies inspects cookie attributes on every collected response.
type Cookies struct{}

func (Cookies) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.cookies",
		Name: "Cookie attributes",
		Description: "Checks cookies for missing Secure, HttpOnly, and SameSite attributes, SameSite=None, " +
			"attributes browsers reject or ignore, F5 BIG-IP and Citrix NetScaler cookies that encode internal addresses, cookies set " +
			"twice in one response, passwords kept in cookies, and session cookies without a __Host- or __Secure- prefix.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Passive,
		Tags:          []string{"cookies"},
		Rules: []string{ruleCookieSecure, ruleCookieHTTPOnly, ruleCookieSameSite, ruleCookieSameSiteNone,
			ruleCookieNoneInsecure, ruleCookieSecureHTTP, ruleCookieECB, ruleCookieNoPrefixAny, ruleCookieBigIP, ruleCookieNetScaler, ruleCookiePrefix, ruleCookieDomain,
			ruleCookieDuplicate, ruleCookiePassword, ruleCookieNoPrefix, ruleCookieTooLarge, ruleCookieLongLived},
	}
}

func (Cookies) Run(_ context.Context, env *engine.Env) error {
	inspectCookies(env, pages(env), nil)
	return nil
}

// LaterCookies inspects, once the scan is done, the cookies that no page the
// crawl collected had set: those a form's answer sets, seen when another
// check submitted it.
type LaterCookies struct{}

func (LaterCookies) Meta() engine.Meta {
	m := Cookies{}.Meta()
	m.ID, m.Name, m.Phase = "http.cookies.later", "Cookie attributes (answers to forms)", engine.PhaseFinal
	m.Description = "Checks the cookies set during the scan that no crawled page sets, such as those in the answer to a form, for the " +
		"same missing attributes as http.cookies. Sends nothing."
	return m
}

func (LaterCookies) Run(_ context.Context, env *engine.Env) error {
	known := map[string]bool{}
	for _, ex := range pages(env) {
		for _, raw := range ex.Response.Header.Values("Set-Cookie") {
			if c, err := parseSetCookie(raw); err == nil {
				known[c.Name] = true
			}
		}
	}
	if info, ok := engine.Get(env.KB, facts.Session); ok {
		for name := range cookieNames(info.Cookie) {
			known[name] = true // http.cookies' own
		}
	}
	var later []*httpx.Exchange
	for _, ex := range env.HTTP.CookieSetters() {
		if strings.EqualFold(ex.Request.URL.Host, env.Target.Host) {
			later = append(later, ex)
		}
	}
	inspectCookies(env, later, func(name string) bool {
		return known[name] || ownCookie.MatchString(name)
	})
	return nil
}

// ownCookie is a cookie a payload of ours set, through a header injection.
var ownCookie = regexp.MustCompile(`(?i)^yw|yawast`)

// inspectCookies reports on the cookies the responses set, but for the
// names skip (nil for none) leaves out.
func inspectCookies(env *engine.Env, exs []*httpx.Exchange, skip func(string) bool) {
	// Report each cookie/rule pair once, at the first page that set it.
	seen := map[string]bool{}
	// Secure cookies over HTTP are one site-level problem (the site is served
	// without TLS), reported once listing the cookies.
	var overHTTP []string
	var overHTTPAt *httpx.Exchange
	// Other cookies without a prefix (ASVS asks it of every cookie): one
	// finding for the site, listing them, with the prefix each can take.
	var others []string
	var othersAt *httpx.Exchange
	password := ""
	if pw := env.Settings.Auth.Primary().Password(); len(pw) >= minPasswordLen {
		password = pw
	}
	// The session's cookies, by name: signing in set them.
	session := map[string]bool{}
	if info, ok := engine.Get(env.KB, facts.Session); ok {
		for name := range cookieNames(info.Cookie) {
			session[name] = true
		}
	}
	for _, ex := range exs {
		https := strings.EqualFold(ex.Request.URL.Scheme, "https")
		set := ex.Response.Header.Values("Set-Cookie")
		// The same name, domain, and path set more than once in one
		// response: which value the browser keeps depends on the order.
		count := map[string]int{}
		// Password cookies are masked in the evidence of every finding
		// about this response, not only their own.
		var secret []*http.Cookie
		now := time.Now()
		if d, err := http.ParseTime(ex.Response.Header.Get("Date")); err == nil {
			now = d
		}
		for _, raw := range set {
			if c, err := parseSetCookie(raw); err == nil && !deleting(c, now) {
				count[c.Name+"|"+strings.ToLower(c.Domain)+"|"+c.Path]++
				if passwordInCookie(c, password) != "" {
					secret = append(secret, c)
				}
			}
		}
		for _, raw := range set {
			c, err := parseSetCookie(raw)
			if err != nil || deleting(c, now) || (skip != nil && skip(c.Name)) {
				continue
			}
			emit := func(rule string, data map[string]string) {
				k := rule + "|" + c.Name
				if seen[k] {
					return
				}
				seen[k] = true
				ev := ex.Evidence()
				ev.Highlight = "Set-Cookie: " + raw
				for _, sc := range secret {
					maskCookie(&ev, sc.Name, sc.Value)
					ev.Highlight = strings.ReplaceAll(ev.Highlight, sc.Name+"="+sc.Value, sc.Name+"="+maskedValue)
				}
				ev.Data = data
				env.Emit(finding.Finding{
					RuleID:     rule,
					Confidence: finding.ConfidenceCertain,
					Location:   finding.Location{URL: ex.Request.URL.String(), Method: ex.Request.Method},
					Key:        c.Name,
					Evidence:   ev,
				})
			}
			if https && !c.Secure {
				emit(ruleCookieSecure, nil)
			}
			if n, block := ecbRepeats(c.Value); n > 0 {
				emit(ruleCookieECB, map[string]string{"blocks": strconv.Itoa(n), "repeated_block": block,
					"how": "the value, decoded, is " + strconv.Itoa(n) + " blocks of 16 bytes, and one random-looking block " +
						"appears more than once at a block boundary: the pattern of ECB mode"})
			}
			if !https && c.Secure && !slices.Contains(overHTTP, c.Name) {
				overHTTP = append(overHTTP, c.Name)
				if overHTTPAt == nil {
					overHTTPAt = ex
				}
			}
			// A CSRF token's cookie is read by the page's script to send back
			// in a header (Django's csrftoken, Angular's XSRF-TOKEN): HttpOnly
			// would break the double-submit defense it is.
			if !c.HttpOnly && !csrfCookie.MatchString(c.Name) {
				emit(ruleCookieHTTPOnly, nil)
			}
			// Absent leaves SameSite zero; a bare or unrecognized attribute
			// parses as SameSiteDefaultMode. Both defer to browser defaults.
			switch c.SameSite {
			case 0, http.SameSiteDefaultMode:
				emit(ruleCookieSameSite, nil)
			case http.SameSiteNoneMode:
				if c.Secure {
					emit(ruleCookieSameSiteNone, nil)
				} else {
					emit(ruleCookieNoneInsecure, nil)
				}
			}
			if problems := prefixProblems(c, https); len(problems) > 0 {
				emit(ruleCookiePrefix, map[string]string{"problems": strings.Join(problems, "; ")})
			}
			if https && c.Secure && !prefixed(c.Name) {
				if session[c.Name] || sessionCookie.MatchString(c.Name) {
					emit(ruleCookieNoPrefix, map[string]string{"suggested": prefixFor(c)})
				} else if !slices.Contains(others, c.Name+" ("+prefixFor(c)+")") {
					others = append(others, c.Name+" ("+prefixFor(c)+")")
					if othersAt == nil {
						othersAt = ex
					}
				}
			}
			if c.Domain != "" && sessionCookie.MatchString(c.Name) {
				emit(ruleCookieDomain, map[string]string{"domain": c.Domain})
			}
			// Browsers store a cookie whose name and value are at most 4,096
			// bytes (RFC 6265bis), and drop a larger one without a word.
			// A session that outlives a month: remember-me cookies are long
			// by design, and aren't counted.
			// A CSRF token's cookie (Django's csrftoken, set at sign-in too) is
			// no session, and lives long by design.
			// Nor is a marker with a value too short to be one (Nextcloud's
			// nc_sameSiteCookielax=true, set at sign-in).
			if (session[c.Name] || sessionCookie.MatchString(c.Name)) && !rememberCookie.MatchString(c.Name) && !csrfCookie.MatchString(c.Name) &&
				len(c.Value) >= minSessionValue {
				if life := cookieLife(c, now); life > maxSessionCookieLife {
					emit(ruleCookieLongLived, map[string]string{"lifetime": life.Round(time.Hour).String()})
				}
			}
			if n := len(c.Name) + len(c.Value); n > 4096 {
				emit(ruleCookieTooLarge, map[string]string{"bytes": strconv.Itoa(n)})
			}
			if n := count[c.Name+"|"+strings.ToLower(c.Domain)+"|"+c.Path]; n > 1 {
				emit(ruleCookieDuplicate, map[string]string{"times": strconv.Itoa(n)})
			}
			if how := passwordInCookie(c, password); how != "" {
				emit(ruleCookiePassword, map[string]string{"found_by": how})
			}
			if strings.HasPrefix(strings.ToLower(c.Name), "bigipserver") {
				// Only an internal address is a disclosure (yawast-ng's rule):
				// a public one is what the site already answers on, or a
				// server anyone can find.
				if ip, port, ok := decodeBigIP(c.Value); ok && internalAddr(ip) {
					emit(ruleCookieBigIP, map[string]string{"ip": ip.String(), "port": strconv.Itoa(port)})
				}
			}
			if vserver, ip, port, ok := decodeNetScaler(c.Name, c.Value); ok && internalAddr(ip) {
				emit(ruleCookieNetScaler, map[string]string{"ip": ip.String(), "port": strconv.Itoa(port), "vserver": vserver})
			}
		}
	}
	// The cookies signing in set (in the browser, so not among the pages).
	if info, ok := engine.Get(env.KB, facts.Session); ok && password != "" && skip == nil {
		for _, part := range strings.Split(info.Cookie, ";") {
			name, value, ok := strings.Cut(strings.TrimSpace(part), "=")
			if !ok || seen[ruleCookiePassword+"|"+name] {
				continue
			}
			if how := passwordInCookie(&http.Cookie{Name: name, Value: value}, password); how != "" { //nolint:gosec // parsed to inspect, not set
				seen[ruleCookiePassword+"|"+name] = true
				where := env.Target.String() // credentials sent as they are: no sign-in page
				if info.LoginURL != nil {
					where = info.LoginURL.String()
				}
				env.Emit(finding.Finding{
					RuleID: ruleCookiePassword, Confidence: finding.ConfidenceCertain,
					Location: finding.Location{URL: where}, Key: name,
					Evidence: finding.Evidence{Highlight: name + "=" + maskedValue,
						Data: map[string]string{"found_by": how, "set_by": "signing in"}},
				})
			}
		}
	}
	if len(others) > 0 {
		ev := othersAt.Evidence()
		ev.Data = map[string]string{"cookies": strings.Join(others, ", "),
			"how": "cookies set over HTTPS, with Secure, whose names have no __Host- or __Secure- prefix (the prefix each can take as it is set)"}
		env.Emit(finding.Finding{RuleID: ruleCookieNoPrefixAny, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: othersAt.Request.URL.String(), Method: othersAt.Request.Method}, Key: "other", Evidence: ev})
	}
	if overHTTPAt != nil {
		ev := overHTTPAt.Evidence()
		ev.Highlight = strings.Join(overHTTP, ", ")
		ev.Data = map[string]string{"cookies": strings.Join(overHTTP, ", ")}
		env.Emit(finding.Finding{
			RuleID: ruleCookieSecureHTTP, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: env.Target.String(), Method: "GET"}, Evidence: ev,
		})
	}
}

// deleting reports a Set-Cookie that removes the cookie (Max-Age of zero or
// less, or an expiry before the response's date): its attributes don't
// matter, as no cookie is left. WordPress's sign-in page clears its
// authentication cookies, twice each, for visitors who aren't signed in.
func deleting(c *http.Cookie, now time.Time) bool {
	return c.MaxAge < 0 || (!c.Expires.IsZero() && c.Expires.Before(now))
}

// minPasswordLen is the shortest sign-in password looked for in cookie
// values; shorter ones match by chance.
const minPasswordLen = 6

// passwordCookie recognizes cookie names that say they hold a password.
var passwordCookie = regexp.MustCompile(`(?i)(?:^|[_.-])(?:pass|passwd|password|pwd)(?:$|[_.-])`)

// maskedValue replaces a password cookie's value in evidence.
const maskedValue = "[masked]"

// passwordInCookie reports how a cookie was found to hold a password: its
// name says so, or its value holds the sign-in password, as is, URL
// encoded, or Base64 encoded. "" means it was not.
func passwordInCookie(c *http.Cookie, password string) string {
	v := strings.Trim(c.Value, `"`)
	if v == "" || strings.EqualFold(v, "deleted") || c.MaxAge < 0 {
		return ""
	}
	if password != "" {
		for _, d := range decodings(v) {
			if strings.Contains(d, password) {
				return "sign-in password"
			}
		}
	}
	if passwordCookie.MatchString(c.Name) {
		return "name"
	}
	return ""
}

// decodings returns a cookie value as is, URL decoded, and Base64 decoded
// (standard and URL alphabets, padded or not).
func decodings(v string) []string {
	out := []string{v}
	if u, err := url.QueryUnescape(v); err == nil && u != v {
		out = append(out, u)
	}
	for _, s := range slices.Clone(out) {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(s); err == nil {
				out = append(out, string(b))
				break
			}
		}
	}
	return out
}

// maskCookie replaces a cookie's value in a finding's evidence (the
// response's Set-Cookie headers and the request's Cookie header).
func maskCookie(ev *finding.Evidence, name, value string) {
	if value == "" {
		return
	}
	mask := func(h map[string][]string) {
		for k, vs := range h {
			for i, v := range vs {
				h[k][i] = strings.ReplaceAll(v, name+"="+value, name+"="+maskedValue)
			}
		}
	}
	if ev.Response != nil {
		mask(ev.Response.Headers)
		ev.Response.Body = strings.ReplaceAll(ev.Response.Body, value, maskedValue)
	}
	if ev.Request != nil {
		mask(ev.Request.Headers)
	}
}

// minSessionValue is the shortest value taken for a session's: shorter
// can't hold an identifier no one guesses.
const minSessionValue = 8

// csrfCookie recognizes the cookies of double-submit CSRF defenses.
var csrfCookie = regexp.MustCompile(`(?i)csrf|xsrf`)

// sessionCookie recognizes cookies that likely carry a session or
// credentials.
var sessionCookie = regexp.MustCompile(`(?i)sess|^sid$|_sid$|auth|token|jwt|login|remember|identity|^connect\.sid$`)

// prefixProblems lists why browsers reject a cookie with a __Secure- or
// __Host- prefix (RFC 6265bis): it lacks Secure, was set over HTTP, or (for
// __Host-) has a Domain or a Path other than /.
func prefixProblems(c *http.Cookie, https bool) []string {
	lower := strings.ToLower(c.Name)
	host := strings.HasPrefix(lower, "__host-")
	if !host && !strings.HasPrefix(lower, "__secure-") {
		return nil
	}
	var out []string
	if !c.Secure {
		out = append(out, "no Secure attribute")
	}
	if !https {
		out = append(out, "set over HTTP")
	}
	if host && c.Domain != "" {
		out = append(out, "a Domain attribute")
	}
	if host && c.Path != "/" {
		out = append(out, "Path is not /")
	}
	return out
}

var (
	bigIPv4     = regexp.MustCompile(`^(\d{1,10})\.(\d{1,5})\.0000$`)
	bigIPRDv4   = regexp.MustCompile(`^rd\d+o0{20}ffff([0-9a-f]{8})o(\d{1,5})$`)
	bigIPv6     = regexp.MustCompile(`^vi([0-9a-f]{32})\.(\d{1,5})$`)
	bigIPRDIPv6 = regexp.MustCompile(`^rd\d+o([0-9a-f]{32})o(\d{1,5})$`)
)

// netScalerValue is a Citrix NetScaler (ADC) persistence cookie's value:
// eight characters, the service's IPv4 address XORed with 0x03081e11, a
// fixed run, and its port XORed with 0x3630, in hex.
var netScalerValue = regexp.MustCompile(`^[0-9a-f]{8}([0-9a-f]{8})[0-9a-f]{24}([0-9a-f]{4})$`)

// decodeNetScaler decodes a NetScaler persistence cookie (NSC_<name>): the
// virtual server's name, each letter shifted one place on (CVE-2007-6192),
// and the service's address and port. Encrypted cookies (the recommended
// configuration) do not match and are ignored.
func decodeNetScaler(name, value string) (string, net.IP, int, bool) {
	if !strings.HasPrefix(name, "NSC_") {
		return "", nil, 0, false
	}
	m := netScalerValue.FindStringSubmatch(strings.ToLower(strings.TrimSpace(value)))
	if m == nil {
		return "", nil, 0, false
	}
	ipEnc, err1 := strconv.ParseUint(m[1], 16, 32)
	portEnc, err2 := strconv.ParseUint(m[2], 16, 16)
	if err1 != nil || err2 != nil {
		return "", nil, 0, false
	}
	ip := make(net.IP, 4)
	binary.BigEndian.PutUint32(ip, uint32(ipEnc)^0x03081e11)
	vserver := []rune(strings.TrimPrefix(name, "NSC_"))
	for i, r := range vserver {
		switch {
		case r == 'a':
			vserver[i] = 'z'
		case r == 'A':
			vserver[i] = 'Z'
		case r > 'a' && r <= 'z', r > 'A' && r <= 'Z':
			vserver[i] = r - 1
		}
	}
	return string(vserver), ip, int(uint16(portEnc) ^ 0x3630), true
}

// decodeBigIP decodes the F5 BIG-IP persistence cookie formats. Encrypted
// cookies (the recommended configuration) do not match and are ignored.
func decodeBigIP(v string) (net.IP, int, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	// port parses a decimal port, optionally stored byte-swapped.
	port := func(s string, swapped bool) (int, bool) {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > 0xffff {
			return 0, false
		}
		if swapped {
			n = (n&0xff)<<8 | (n>>8)&0xff
		}
		return n, true
	}
	switch {
	case bigIPv4.MatchString(v):
		m := bigIPv4.FindStringSubmatch(v)
		n, err := strconv.ParseUint(m[1], 10, 32)
		p, ok := port(m[2], true)
		if err != nil || !ok {
			return nil, 0, false
		}
		ip := make(net.IP, 4)
		binary.LittleEndian.PutUint32(ip, uint32(n))
		return ip, p, true
	case bigIPRDv4.MatchString(v):
		m := bigIPRDv4.FindStringSubmatch(v)
		b, err := hex.DecodeString(m[1])
		p, ok := port(m[2], false)
		if err != nil || !ok {
			return nil, 0, false
		}
		return net.IP(b), p, true
	case bigIPv6.MatchString(v):
		m := bigIPv6.FindStringSubmatch(v)
		b, err := hex.DecodeString(m[1])
		p, ok := port(m[2], true)
		if err != nil || !ok {
			return nil, 0, false
		}
		return net.IP(b), p, true
	case bigIPRDIPv6.MatchString(v):
		m := bigIPRDIPv6.FindStringSubmatch(v)
		b, err := hex.DecodeString(m[1])
		p, ok := port(m[2], false)
		if err != nil || !ok {
			return nil, 0, false
		}
		return net.IP(b), p, true
	}
	return nil, 0, false
}

// cgnat is the shared address space of RFC 6598, used inside carriers and
// clouds.
var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

// internalAddr reports an address that isn't reachable from the internet:
// private, loopback, link-local, or shared (CGNAT).
func internalAddr(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || cgnat.Contains(ip)
}

// parseSetCookie parses a Set-Cookie header. Go's parser rejects cookies
// browsers accept, whose name isn't an RFC 6265 token (PHP's cart[items])
// or whose value holds quotes, backslashes, or non-ASCII bytes (JSON); they
// are read leniently instead, as browsers and yawast-ng do, so their
// attributes are still checked.
func parseSetCookie(raw string) (*http.Cookie, error) {
	if c, err := http.ParseSetCookie(raw); err == nil {
		return c, nil
	}
	parts := strings.Split(raw, ";")
	name, value, ok := strings.Cut(parts[0], "=")
	name = strings.TrimSpace(name)
	if !ok || name == "" {
		return nil, errors.New("not a cookie")
	}
	c := &http.Cookie{Name: name, Value: strings.TrimSpace(value), Raw: raw}
	for _, attr := range parts[1:] {
		k, v, _ := strings.Cut(strings.TrimSpace(attr), "=")
		v = strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "secure":
			c.Secure = true
		case "httponly":
			c.HttpOnly = true
		case "domain":
			c.Domain = strings.TrimPrefix(v, ".")
		case "path":
			c.Path = v
		case "samesite":
			switch strings.ToLower(v) {
			case "lax":
				c.SameSite = http.SameSiteLaxMode
			case "strict":
				c.SameSite = http.SameSiteStrictMode
			case "none":
				c.SameSite = http.SameSiteNoneMode
			default:
				c.SameSite = http.SameSiteDefaultMode
			}
		case "max-age":
			if n, err := strconv.Atoi(v); err == nil {
				c.MaxAge = n
				if n <= 0 {
					c.MaxAge = -1
				}
			}
		case "expires":
			if t, err := http.ParseTime(v); err == nil {
				c.Expires = t
			} else if t, err := time.Parse("Mon, 02-Jan-2006 15:04:05 MST", v); err == nil {
				c.Expires = t // the Netscape form older PHP writes
			}
		case "partitioned":
			c.Partitioned = true
		}
	}
	return c, nil
}

// prefixed reports a cookie name with a __Host- or __Secure- prefix (any
// case: browsers since 2024 match them so).
func prefixed(name string) bool {
	n := strings.ToLower(name)
	return strings.HasPrefix(n, "__host-") || strings.HasPrefix(n, "__secure-")
}

// prefixFor is the prefix a cookie could take as it is set: __Host- when
// it's for this host alone (no Domain) and the whole site (Path=/), which
// also keeps subdomains from setting or overwriting it; else __Secure-.
func prefixFor(c *http.Cookie) string {
	if c.Domain == "" && c.Path == "/" {
		return "__Host-"
	}
	return "__Secure-"
}

// cookieNames returns the names in a Cookie header value.
func cookieNames(header string) map[string]bool {
	out := map[string]bool{}
	for _, part := range strings.Split(header, ";") {
		if name, _, ok := strings.Cut(strings.TrimSpace(part), "="); ok && name != "" {
			out[name] = true
		}
	}
	return out
}

// maxSessionCookieLife is the longest session cookie lifetime not reported.
const maxSessionCookieLife = 30 * 24 * time.Hour

// rememberCookie names cookies meant to outlive sessions.
var rememberCookie = regexp.MustCompile(`(?i)remember|persist|keep|stay|long`)

// cookieLife is how long a cookie lasts from now (Max-Age wins), 0 for one
// that ends with the browser session.
func cookieLife(c *http.Cookie, now time.Time) time.Duration {
	switch {
	case c.MaxAge > 0:
		return time.Duration(c.MaxAge) * time.Second
	case !c.Expires.IsZero():
		return c.Expires.Sub(now)
	}
	return 0
}

// ecbBlock is the block size ECB patterns are looked for in (AES).
const ecbBlock = 16

// ecbRepeats looks for ECB mode in a cookie value: decoded (Base64, either
// alphabet, or hex), three or more whole 16-byte blocks, one of which, with
// 12 or more distinct bytes (ciphertext, not padding or text), appears
// twice at block boundaries. Random blocks never repeat; ECB encrypts equal
// plaintext blocks (a repeated field, padding of the same length) alike.
// It returns the number of blocks and the repeated one in hex, or 0.
func ecbRepeats(v string) (int, string) {
	v = strings.Trim(v, `"`)
	// Percent-encoding only: a + is Base64's, not a space.
	if u, err := url.PathUnescape(v); err == nil {
		v = u
	}
	var raw []byte
	if len(v)%2 == 0 && hexValue.MatchString(v) {
		raw, _ = hex.DecodeString(v)
	} else {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(v); err == nil {
				raw = b
				break
			}
		}
	}
	if len(raw) < 3*ecbBlock || len(raw)%ecbBlock != 0 {
		return 0, ""
	}
	seen := map[string]bool{}
	for i := 0; i < len(raw); i += ecbBlock {
		b := raw[i : i+ecbBlock]
		distinct := map[byte]bool{}
		for _, c := range b {
			distinct[c] = true
		}
		if len(distinct) < 12 {
			continue
		}
		if seen[string(b)] {
			return len(raw) / ecbBlock, hex.EncodeToString(b)
		}
		seen[string(b)] = true
	}
	return 0, ""
}
