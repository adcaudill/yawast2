package privacy

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/pkg/finding"
)

// excerptLen is how much of the decoded text around a value evidence shows.
const excerptLen = 600

// redact replaces the real secrets' forms in s.
func redact(s string, real []value) string {
	for _, v := range real {
		for _, f := range v.forms {
			if !f.hashed {
				s = strings.ReplaceAll(s, f.s, "[redacted: "+v.kind.name+"]")
			}
		}
	}
	return s
}

// excerpt is the text around a hit.
func excerpt(h hit) string {
	start := max(0, h.found-excerptLen/2)
	end := min(len(h.p.text), h.found+len(h.f.s)+excerptLen/2)
	s := strings.ToValidUTF8(h.p.text[start:end], "�")
	if start > 0 {
		s = "…" + s
	}
	if end < len(h.p.text) {
		s += "…"
	}
	return s
}

// report emits a finding per destination, kind of data, and field (the
// first request that showed it), and an observation per hashed identifier.
func report(env *engine.Env, hits []hit) {
	var real []value
	for _, h := range hits {
		if h.v.real {
			real = append(real, h.v)
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return depth(hits[i]) > depth(hits[j]) }) // the most decoded first
	seen := map[string]bool{}
	for _, h := range hits {
		if h.v.kind.rule == "" {
			continue
		}
		if h.v.kind == kindURLToken && strings.EqualFold(h.p.where, "header Referer") {
			continue // the page's URL in the Referer header: http.content.referer-leak's
		}
		key := h.v.kind.rule + "|" + h.d.name() + "|" + h.v.kind.name + "|" + h.v.field
		if seen[key] {
			continue
		}
		seen[key] = true
		how := strings.Join(h.p.how, " → ")
		where := h.p.where
		if how != "" {
			where += ": " + how
		}
		if h.f.hashed {
			env.Observe(finding.Observation{Kind: "privacy.hashed-identifier", Subject: h.d.name(), Value: h.v.kind.name,
				Data: map[string]string{"category": h.d.category(), "host": h.d.host, "field": h.v.field, "page": h.page,
					"hash": h.f.label, "where": where}})
			continue
		}
		u := redact(h.o.URL, real)
		msg := &finding.HTTPMessage{Method: h.o.Method, URL: u, Headers: map[string][]string{}}
		for k, v := range h.o.Headers {
			if strings.EqualFold(k, "Referer") || strings.EqualFold(k, "Content-Type") {
				msg.Headers[k] = []string{redact(v, real)}
			}
		}
		text := excerpt(h)
		if h.v.real {
			text = redact(text, real)
		}
		msg.Body = text
		ev := finding.Evidence{Request: msg, Payload: h.v.text, Highlight: h.f.s}
		if h.v.real {
			ev.Payload, ev.Highlight = "", "[redacted: "+h.v.kind.name+"]"
		}
		data := map[string]string{
			"vendor": h.d.name(), "category": h.d.category(), "host": h.d.host, "data": h.v.kind.name, "field": h.v.field,
			"where": where, "written": h.f.label, "request_type": h.o.Type, "page": h.page,
		}
		if h.d.proxied {
			data["proxied"] = "the vendor's endpoint on the site's own host"
		}
		if h.o.Blocked {
			data["held"] = "answered in the browser: this request never left"
		}
		shown := fmt.Sprintf("%s (%s) was sent to %s (%s), in the %s", h.v.kind.name, h.v.field, h.d.name(), h.d.category(), where)
		if !h.v.real {
			shown = fmt.Sprintf("%s typed into %q (%s) was sent to %s (%s), in the %s", h.v.kind.name, h.v.field, h.v.text, h.d.name(),
				h.d.category(), where)
		}
		data["shown"] = shown
		ev.Data = data
		env.Emit(finding.Finding{RuleID: h.v.kind.rule, Confidence: finding.ConfidenceCertain,
			Location: finding.Location{URL: pageURL(h.page), Method: "GET", Parameter: h.v.field},
			Key:      h.d.name() + ": " + h.v.kind.name, Evidence: ev})
	}
}

// depth ranks a hit by how much decoding found it.
func depth(h hit) int { return len(h.p.how) }

func pageURL(p string) string {
	if u, err := url.Parse(p); err == nil {
		return u.String()
	}
	return p
}
