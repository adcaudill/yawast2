# Known framework secrets lab

Real Express, Laravel, and Rails apps whose cookies are signed or encrypted
with a secret from documentation or a product's example configuration,
and twins with random secrets, for `http.known-secrets`.

| Port | App | Secret | Expected |
|---|---|---|---|
| 9821 | Express 4: express-session, cookie-parser's signed cookies, cookie-session (`/cart`) | `keyboard cat` (express-session's README) | `http.express.known-secret` |
| 9822 | the same | random | nothing |
| 9823 | Laravel (the current skeleton) | `SomeRandomStringOf32CharsExactly` (Firefly III's `.env.example`) | `http.laravel.known-key` |
| 9824 | the same | random | nothing |
| 9825 | Rails 8 | `replace_with_lengthy_secure_hex` (Chatwoot's `.env.example`) | `http.rails.known-secret` |
| 9826 | the same | random | nothing |

```sh
docker compose -f test/labs/known-secrets/compose.yaml up -d --build   # building Laravel and Rails takes a few minutes
python3 test/labs/known-secrets/validate.py
docker compose -f test/labs/known-secrets/compose.yaml down
```

The check verifies the cookies offline (Express's HMAC-SHA256 signatures
and keygrip's `.sig` cookies; Laravel's MAC over its encrypted values;
Rails's AES-256-GCM session, and the CBC and Rails 3 formats unit-tested
against ActiveSupport's output) and sends nothing forged. `artisan serve`
doesn't hand every environment variable to its server, so the Laravel
image writes `APP_KEY` into `.env` at start.
