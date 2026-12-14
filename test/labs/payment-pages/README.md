# Payment pages

Checkouts modeled on real templates, served by nginx three ways.

| Page | Like | |
|---|---|---|
| `/bootstrap/checkout.html` | Bootstrap 5.3's checkout example | card fields; Bootstrap from jsDelivr with SRI; Google's tag manager and Intercom without |
| `/stripe/checkout.html` | Stripe's Payment Element quickstart | Stripe.js, and the site's own script |
| `/braintree/checkout.html` | Braintree Hosted Fields | Braintree's scripts, and an analytics script without SRI |

| Port | Served |
|---|---|
| 9210 | HTTPS, no policy |
| 9211 | HTTPS; the Stripe page with a strict policy (script-src 'self' https://js.stripe.com, and report-uri) |
| 9212 | plain HTTP |

```sh
docker compose -f test/labs/payment-pages/compose.yaml up -d --build
for u in https://127.0.0.1:9210/ https://127.0.0.1:9211/ http://127.0.0.1:9212/; do
  yawast scan $u --checks 'recon.root,discovery.crawl,http.payment'
done
docker compose -f test/labs/payment-pages/compose.yaml down
```

## Results

| | 9210 | 9211 | 9212 |
|---|---|---|---|
| Bootstrap | `script-integrity` (the tag manager, Intercom), `no-csp` | the same | the same, and `insecure` |
| Stripe | `no-csp` | nothing | `no-csp`, `insecure` |
| Braintree | `script-integrity` (the analytics script), `no-csp` | the same | the same, and `insecure` |

Each payment page's scripts are listed in a `payment.scripts`
observation. Bootstrap's jsDelivr script, with its integrity attribute,
isn't flagged; nor are Stripe's and Braintree's own scripts, which their
providers say not to pin.
