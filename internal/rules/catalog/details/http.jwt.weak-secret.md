---
impact: >-
  Anyone who knows the secret can sign their own tokens with any claims: sign
  in as any user, including administrators, without a password.
---
The site's JSON Web Tokens are signed with HMAC using a known secret, which
yawast found by checking the token's signature offline, without sending
anything: yawast's own list of defaults from tutorials and framework
templates, then the roughly 100,000 secrets of
[wallarm/jwt-secrets](https://github.com/wallarm/jwt-secrets), collected
from public code and documentation. The finding names the secret: anyone
can look it up the same way.

## How to fix it

Sign tokens with a long random secret (32 bytes or more from a secure random
generator), kept in your secrets manager rather than in code, and rotate it
now, which invalidates every existing token. Consider asymmetric signatures
(RS256, ES256, EdDSA), so the services that verify tokens can't sign them.
Configure verification to accept only the algorithm you use.
