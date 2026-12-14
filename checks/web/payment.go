package web

import (
	"context"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/adcaudill/yawast2/internal/csp"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/htmlx"
	"github.com/adcaudill/yawast2/internal/httpx"
	"github.com/adcaudill/yawast2/pkg/finding"
)

func init() { engine.Register(PaymentPages{}) }

const (
	rulePaymentScripts  = "http.payment.script-integrity"
	rulePaymentNoCSP    = "http.payment.no-csp"
	rulePaymentInsecure = "http.payment.insecure"
)

var (
	// inputTag is an input element, and its attributes.
	inputTag = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	// cardAutocomplete are the autocomplete tokens of card fields.
	cardAutocomplete = regexp.MustCompile(`(?i)\bautocomplete\s*=\s*["']?[^"'>]*\bcc-(?:number|csc|exp)\b`)
	// cardFieldName is a card number or security code field's name or id.
	cardFieldName = regexp.MustCompile(`(?i)\b(?:name|id)\s*=\s*["']?[^"'>\s]*(?:card[_-]?(?:num|number|no)\b|cardnumber|ccnum|cc[_-]?number|` +
		`cc[_-]?num\b|\bcvv2?\b|\bcvc2?\b|card[_-]?(?:cvv|cvc|code|security))`)
	// typeHidden is a hidden input, never a field a customer types into.
	typeHidden = regexp.MustCompile(`(?i)\btype\s*=\s*["']?hidden`)
)

// paymentProviders are hosts of payment providers' embedded forms and
// scripts. Their scripts aren't held to Subresource Integrity: providers
// change them without notice and say not to pin them (an allow-list in the
// policy is the control for them).
var paymentProviders = []string{
	"js.stripe.com", "checkout.stripe.com", "js.braintreegateway.com", "assets.braintreegateway.com",
	"checkoutshopper-live.adyen.com", "checkoutshopper-test.adyen.com", "web.squarecdn.com", "js.squareup.com",
	"sandbox.web.squarecdn.com", "www.paypal.com", "www.paypalobjects.com", "cdn.checkout.com", "js.authorize.net",
	"jstest.authorize.net", "js.recurly.com", "core.spreedly.com",
}

func paymentProvider(host string) bool {
	host = strings.ToLower(host)
	for _, p := range paymentProviders {
		if host == p || strings.HasSuffix(host, "."+p) {
			return true
		}
	}
	return false
}

// PaymentPages finds payment pages, those with card fields (by their
// autocomplete tokens, or names) or a payment provider's embedded form,
// and reports what PCI DSS asks of them: scripts from other sites without
// Subresource Integrity (6.4.3; providers' own scripts aside), no
// Content-Security-Policy restricting scripts (11.6.1), and the page or
// its card form over HTTP (4.2.1). Each payment page's scripts are listed
// in an observation, the inventory 6.4.3 asks for.
type PaymentPages struct{}

func (PaymentPages) Meta() engine.Meta {
	return engine.Meta{
		ID:   "http.payment",
		Name: "Payment pages",
		Description: "Finds pages with card fields or a payment provider's embedded form, lists their scripts, and reports " +
			"other sites' scripts without integrity checks, no script-restricting Content-Security-Policy, and HTTP.",
		Phase:         engine.PhaseAnalysis,
		Intrusiveness: engine.Passive,
		Tags:          []string{"payment", "content", "csp"},
		Rules:         []string{rulePaymentScripts, rulePaymentNoCSP, rulePaymentInsecure},
		Observes:      []string{"payment.scripts"},
	}
}

// paymentKind says how a page takes payment: "card fields", "an embedded
// payment form" (a provider's frame or script), or "" for neither.
func paymentKind(ex *httpx.Exchange, resources []htmlx.Resource) string {
	for _, tag := range inputTag.FindAllString(string(ex.Body), -1) {
		if !typeHidden.MatchString(tag) && (cardAutocomplete.MatchString(tag) || cardFieldName.MatchString(tag)) {
			return "card fields"
		}
	}
	for _, r := range resources {
		if (r.Tag == "script" || r.Tag == "iframe") && r.URL != nil && paymentProvider(r.URL.Hostname()) {
			return "an embedded payment form"
		}
	}
	return ""
}

func (PaymentPages) Run(_ context.Context, env *engine.Env) error {
	seen := map[string]bool{}
	for _, ex := range pages(env) {
		page := ex.Request.URL
		if !isHTML(ex) || ex.Response.StatusCode >= 400 || seen[page.Path] {
			continue
		}
		resources := htmlx.Resources(page, ex.Body)
		kind := paymentKind(ex, resources)
		if kind == "" {
			continue
		}
		seen[page.Path] = true
		https := strings.EqualFold(page.Scheme, "https")
		emit := func(rule, highlight string, data map[string]string) {
			ev := ex.Evidence()
			ev.Highlight = highlight
			data["payment"] = kind
			ev.Data = data
			env.Emit(finding.Finding{RuleID: rule, Confidence: finding.ConfidenceFirm, Location: location(ex), Evidence: ev})
		}

		// The inventory: every script the page loads, and its inline ones.
		var scripts, unpinned []string
		for _, r := range resources {
			if r.Tag != "script" || r.URL == nil {
				continue
			}
			s := r.URL.String()
			third := !sameSite(r.URL.Hostname(), page.Hostname())
			switch {
			case !third:
				s += " (this site)"
			case paymentProvider(r.URL.Hostname()):
				s += " (payment provider)"
			case r.Integrity != "":
				s += " (integrity " + r.Integrity[:min(len(r.Integrity), 15)] + "...)"
			default:
				s += " (no integrity)"
				unpinned = append(unpinned, r.URL.String())
			}
			scripts = append(scripts, s)
		}
		inline := strings.Count(strings.ToLower(string(ex.Body)), "<script") - len(scripts)
		env.Observe(finding.Observation{Kind: "payment.scripts", Subject: page.String(), Items: scripts,
			Data: map[string]string{"payment": kind, "inline_scripts": strconv.Itoa(max(inline, 0))}})

		if len(unpinned) > 0 {
			sort.Strings(unpinned)
			emit(rulePaymentScripts, unpinned[0], map[string]string{"scripts": strings.Join(unpinned, ", "),
				"count": strconv.Itoa(len(unpinned))})
		}

		// A policy that restricts scripts: enforced, with a script source
		// list that doesn't allow any host.
		restricted, why := false, "no Content-Security-Policy"
		for _, p := range csp.ParseHeader(strings.Join(ex.Response.Header.Values("Content-Security-Policy"), ","), false) {
			if !p.RestrictsScripts() {
				why = "its Content-Security-Policy doesn't restrict scripts"
				continue
			}
			if src := p.ScriptSources(); anySource(src) {
				why = "its Content-Security-Policy allows scripts from anywhere (" + strings.Join(src, " ") + ")"
				continue
			}
			restricted = true
		}
		if !restricted {
			if ex.Response.Header.Get("Content-Security-Policy-Report-Only") != "" && why == "no Content-Security-Policy" {
				why = "its Content-Security-Policy is report-only"
			}
			emit(rulePaymentNoCSP, why, map[string]string{"why": why})
		}

		// Over HTTP: the page, or its card form's action.
		_, forms := htmlx.ParseLinks(page, ex.Body)
		insecure := ""
		if !https {
			insecure = "the payment page is served over http://"
		}
		for _, f := range forms {
			if https && f.Action != nil && strings.EqualFold(f.Action.Scheme, "http") && cardForm(f) {
				insecure = "the card form posts to " + f.Action.String()
			}
		}
		if insecure != "" {
			emit(rulePaymentInsecure, insecure, map[string]string{"why": insecure})
		}
	}
	return nil
}

// cardForm reports whether a form has a card field.
func cardForm(f htmlx.Form) bool {
	for _, fl := range f.Fields {
		ac := strings.ToLower(fl.Autocomplete)
		if strings.HasPrefix(ac, "cc-number") || strings.HasPrefix(ac, "cc-csc") || strings.HasPrefix(ac, "cc-exp") ||
			cardFieldName.MatchString(`name="`+fl.Name+`"`) {
			return true
		}
	}
	return false
}

// anySource reports a script source list that allows any host: *, a bare
// scheme (https:, http:, data:).
func anySource(src []string) bool {
	for _, s := range src {
		switch s {
		case "*", "https:", "http:", "data:", "https://*", "http://*":
			return true
		}
	}
	return false
}
