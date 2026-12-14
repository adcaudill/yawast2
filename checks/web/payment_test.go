package web

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"testing"
)

const checkoutCareless = `<html><head><title>Checkout</title>
<script src="https://www.googletagmanager.com/gtm.js?id=GTM-ABC123"></script>
<script src="https://code.jquery.com/jquery-3.7.1.min.js" integrity="sha384-1H217gwSVyLSIfaLxHbE7dRb3v4mYCKbpQvzx0cegeju1MVsGrX5xXxAvs/HgeFs" crossorigin="anonymous"></script>
<script src="/static/checkout.js"></script>
</head><body><form action="/pay" method="post">
<input name="name" autocomplete="cc-name"><input name="cardnumber" autocomplete="cc-number" inputmode="numeric">
<input name="exp" autocomplete="cc-exp"><input name="cvc" autocomplete="cc-csc"><button>Pay</button></form></body></html>`

const checkoutStripe = `<html><head><title>Checkout</title>
<script src="https://js.stripe.com/v3/"></script><script src="/static/pay.js"></script>
</head><body><form id="payment-form"><div id="card-element"></div><button>Pay</button></form></body></html>`

func paymentSite(page string, headers map[string]string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><body><a href="/checkout">Checkout</a> <a href="/about">About</a> <a href="/admin">Admin</a></body></html>`)
		case "/checkout":
			for k, v := range headers {
				w.Header().Set(k, v)
			}
			fmt.Fprint(w, page)
		case "/admin":
			// Hidden fields named like card fields: no payment page.
			fmt.Fprint(w, `<html><body><form><input type="hidden" name="card_number_last4" value="4242"></form></body></html>`)
		default:
			fmt.Fprint(w, `<html><body>About us</body></html>`)
		}
	})
}

func TestPaymentPages(t *testing.T) {
	t.Parallel()
	strict := map[string]string{"Content-Security-Policy": "default-src 'self'; script-src 'self' https://js.stripe.com; frame-src https://js.stripe.com; report-uri /csp"}
	for _, c := range []struct {
		name    string
		page    string
		headers map[string]string
		tls     bool
		want    string
		kind    string
	}{
		{"careless over TLS", checkoutCareless, nil, true, "http.payment.no-csp|http.payment.script-integrity", "card fields"},
		{"careless over HTTP", checkoutCareless, nil, false, "http.payment.insecure|http.payment.no-csp|http.payment.script-integrity", "card fields"},
		{"report-only policy", checkoutStripe, map[string]string{"Content-Security-Policy-Report-Only": "script-src 'self'"}, true,
			"http.payment.no-csp", "an embedded payment form"},
		{"any-host policy", checkoutStripe, map[string]string{"Content-Security-Policy": "script-src https: 'unsafe-inline'"}, true,
			"http.payment.no-csp", "an embedded payment form"},
		{"Stripe Elements, strict policy", checkoutStripe, strict, true, "", "an embedded payment form"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			rep := scan(t, paymentSite(c.page, c.headers), c.tls, PaymentPages{})
			var got []string
			for _, f := range rep.Findings {
				got = append(got, f.RuleID)
				if !strings.HasSuffix(f.Location.URL, "/checkout") || f.Evidence.Data["payment"] != c.kind {
					t.Errorf("%s: %s %v", f.RuleID, f.Location.URL, f.Evidence.Data)
				}
				if f.RuleID == rulePaymentScripts && f.Evidence.Data["scripts"] != "https://www.googletagmanager.com/gtm.js?id=GTM-ABC123" {
					t.Errorf("unpinned scripts: %s", f.Evidence.Data["scripts"])
				}
			}
			sort.Strings(got)
			if strings.Join(got, "|") != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
			// One inventory, for the checkout page only.
			var inv []string
			for _, o := range rep.Observations {
				if o.Kind == "payment.scripts" {
					inv = append(inv, o.Subject)
				}
			}
			if len(inv) != 1 || !strings.HasSuffix(inv[0], "/checkout") {
				t.Errorf("inventory: %v", inv)
			}
		})
	}
}

// TestPaymentFormToHTTP: a card form on an HTTPS page that posts to an
// http:// address.
func TestPaymentFormToHTTP(t *testing.T) {
	t.Parallel()
	page := strings.Replace(checkoutCareless, `action="/pay"`, `action="http://pay.example.net/charge"`, 1)
	rep := scan(t, paymentSite(page, nil), true, PaymentPages{})
	fs := rules(rep)[rulePaymentInsecure]
	if len(fs) != 1 || fs[0].Evidence.Data["why"] != "the card form posts to http://pay.example.net/charge" {
		t.Errorf("%+v", fs)
	}
}
