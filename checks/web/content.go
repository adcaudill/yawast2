package web

import (
	"context"
	"net"
	"regexp"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(Content{}) }

const (
	ruleMixedContent = "http.content.mixed-content"
	ruleInsecureForm = "http.content.insecure-form"
	ruleSRIMissing   = "http.content.sri-missing"
	ruleInternalIP   = "http.content.internal-ip"
)

// ipv4Pattern finds dotted quads not embedded in longer dotted numbers
// (such as version strings like 1.10.0.1.2).
var ipv4Pattern = regexp.MustCompile(`(?:^|[^\d.])((?:\d{1,3}\.){3}\d{1,3})(?:$|[^\d.]|\.[^\d])`)

// Content analyzes collected pages for mixed content, forms that submit over
// plain HTTP, cross-origin scripts without Subresource Integrity, and
// internal IP addresses.
type Content struct{}

func (Content) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.content",
		Name: "Page content",
		Description: "Finds HTTPS pages that load resources or submit forms over HTTP, cross-origin scripts " +
			"without Subresource Integrity, and private IP addresses in responses.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Passive,
		Tags:          []string{"content"},
		Rules:         []string{ruleMixedContent, ruleInsecureForm, ruleSRIMissing, ruleInternalIP},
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
				if r.Tag == "script" && r.Integrity == "" && r.URL.Host != "" && !strings.EqualFold(r.URL.Host, page.Host) &&
					once(ruleSRIMissing+"|"+r.URL.String()) {
					emit(ex, ruleSRIMissing, r.URL.String(), `<script src="`+r.URL.String()+`">`, nil)
				}
			}
		}

		// Internal addresses in headers and body, each reported once.
		for _, ip := range privateIPs(responseText(ex), targetIP) {
			if once(ruleInternalIP + "|" + ip.String()) {
				emit(ex, ruleInternalIP, ip.String(), ip.String(), nil)
			}
		}
	}
	return nil
}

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
