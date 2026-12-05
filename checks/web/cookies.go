package web

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Cookies{}) }

const (
	ruleCookieSecure       = "http.cookies.secure.missing"
	ruleCookieHTTPOnly     = "http.cookies.httponly.missing"
	ruleCookieSameSite     = "http.cookies.samesite.missing"
	ruleCookieSameSiteNone = "http.cookies.samesite.none"
	ruleCookieNoneInsecure = "http.cookies.samesite.none-insecure"
	ruleCookieSecureHTTP   = "http.cookies.secure.over-http"
	ruleCookieBigIP        = "http.cookies.bigip.ip-disclosure"
	ruleCookiePrefix       = "http.cookies.prefix-invalid"
	ruleCookieDomain       = "http.cookies.domain-broad"
)

// Cookies inspects cookie attributes on every collected response.
type Cookies struct{}

func (Cookies) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.cookies",
		Name: "Cookie attributes",
		Description: "Checks cookies for missing Secure, HttpOnly, and SameSite attributes, SameSite=None, " +
			"attributes browsers reject or ignore, and F5 BIG-IP cookies that encode internal addresses.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Passive,
		Tags:          []string{"cookies"},
		Rules: []string{ruleCookieSecure, ruleCookieHTTPOnly, ruleCookieSameSite, ruleCookieSameSiteNone,
			ruleCookieNoneInsecure, ruleCookieSecureHTTP, ruleCookieBigIP, ruleCookiePrefix, ruleCookieDomain},
	}
}

func (Cookies) Run(_ context.Context, env *engine.Env) error {
	// Report each cookie/rule pair once, at the first page that set it.
	seen := map[string]bool{}
	// Secure cookies over HTTP are one site-level problem (the site is served
	// without TLS), reported once listing the cookies.
	var overHTTP []string
	var overHTTPAt *httpx.Exchange
	for _, ex := range pages(env) {
		https := strings.EqualFold(ex.Request.URL.Scheme, "https")
		for _, raw := range ex.Response.Header.Values("Set-Cookie") {
			c, err := http.ParseSetCookie(raw)
			if err != nil {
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
			if !https && c.Secure && !slices.Contains(overHTTP, c.Name) {
				overHTTP = append(overHTTP, c.Name)
				if overHTTPAt == nil {
					overHTTPAt = ex
				}
			}
			if !c.HttpOnly {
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
			if c.Domain != "" && sessionCookie.MatchString(c.Name) {
				emit(ruleCookieDomain, map[string]string{"domain": c.Domain})
			}
			if strings.HasPrefix(strings.ToLower(c.Name), "bigipserver") {
				if ip, port, ok := decodeBigIP(c.Value); ok {
					emit(ruleCookieBigIP, map[string]string{
						"ip": ip.String(), "port": strconv.Itoa(port), "private": strconv.FormatBool(ip.IsPrivate() || ip.IsLoopback()),
					})
				}
			}
		}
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
	return nil
}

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
