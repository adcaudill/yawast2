---
impact: >-
  Browsers and other clients refuse the connection with a full-page error, so
  the site is effectively down for users, and people who click through
  warnings learn to ignore them.
---
The server presents a certificate whose validity period has ended (or, for
an intermediate, a CA certificate that has).

## How to fix it

Renew the certificate and install it, with its current intermediates.
Automate renewal (ACME clients such as certbot, Caddy, or your platform's
managed certificates), and monitor expiry so a failed renewal is noticed;
certificate lifetimes are getting shorter (200 days from March 2026, 100
from March 2027).
