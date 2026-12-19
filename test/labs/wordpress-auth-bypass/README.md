# WordPress authentication bypass lab

WordPress 6.4 with plugins whose flaws sign a visitor in as anyone, each
site set up by wp-cli (`setup.sh`, the plugins' release zips from
wordpress.org), for `apps.wordpress-woocommerce-payments` and
`apps.wordpress-really-simple-security`.

| Port | Site | Expected |
|---|---|---|
| 10206 | WooCommerce 7.5.1 with WooCommerce Payments 5.6.1; Really Simple Security 9.1.1, two-factor on | `app.wordpress.cve-2023-28121`, `app.wordpress.cve-2024-10924` |
| 10207 | WooCommerce Payments 5.6.2; Really Simple Security 9.1.2, two-factor on | nothing |

```sh
docker compose -f test/labs/wordpress-auth-bypass/compose.yaml up -d
docker compose -f test/labs/wordpress-auth-bypass/compose.yaml wait setup-vulnerable setup-fixed
python3 test/labs/wordpress-auth-bypass/validate.py
docker compose -f test/labs/wordpress-auth-bypass/compose.yaml down -v
```

- **WooCommerce Payments** (no setup: the plugin active is enough) took the
  user a request runs as from `X-WCPAY-PLATFORM-CHECKOUT-USER`. The check
  asks `/wp-json/wp/v2/users/me`, refused without the header (401), and
  with `X-WCPAY-PLATFORM-CHECKOUT-USER: 1`: 5.6.1 answers as the
  administrator. It only reads.
- **Really Simple Security**'s two-factor step that skips setting a method
  up (`/wp-json/reallysimplessl/v1/two_fa/skip_onboarding`, listed in the
  REST index only with two-factor on) checked the sign-in nonce and
  ignored the result, then set a sign-in cookie for the user it was sent.
  The check sends it a user ID no site has and a made-up nonce: 9.1.1 sets
  a `wordpress_logged_in` cookie (for no one), 9.1.2 refuses. No real user
  is signed in. `setup.sh` turns two-factor on (`login_protection_enabled`).

Neither is reachable by a generic check: one is a header no request
carries, the other a nonce check that a made-up value passes only on this
route.
