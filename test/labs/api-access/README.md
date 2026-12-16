# API access lab

For `auth.api-access` and `http.api-spec`: a small JSON API (`app.py`, the
standard library alone) described by `/openapi.json` (OpenAPI 3: a bearer
token for every operation but `/status`, an API key for `/reports`), twice:
once with the weaknesses below, once done right. The token is
`lab-token-123`; the key `lab-key-456`.

| Port | |
|---|---|
| 9661 | vulnerable (`VULN=1`) |
| 9662 | fixed (`VULN=0`) |

| Weakness (9661) | Done right (9662) | Rule |
|---|---|---|
| `GET /api/v2/orders/{id}` checks no token | refused without the token | `auth.api.unauthenticated` |
| `GET /api/v2/profile` takes any bearer token | only the real one | `auth.api.fake-credential` |
| `GET /api/v2/reports` takes any `X-API-Key` | only the real one | `auth.api.fake-credential` |
| `GET /api/v2/users/{id}` answers with `is_admin`, `password_reset_token`, `internal_note`, which its schema doesn't list | only `id`, `name`, `email` | `http.api.undocumented-field` |
| `/api/v1/orders/{id}` still answers | gone (404) | `http.api.old-version` |
| `/api/v1/users/{id}` answers without a token, where `/api/v2/users/{id}` needs one | gone (404) | `http.api.old-version-unauthenticated` |

```sh
docker compose -f test/labs/api-access/compose.yaml up -d
python3 test/labs/api-access/validate.py "$(which yawast)"
docker compose -f test/labs/api-access/compose.yaml down
```

`validate.py` scans both APIs at once, with the bearer token as the scan's
account (`bearer: lab-token-123`), and the API key not given: the
`/reports` operation is tested without an answer to compare (refused
without a key, answered with a made-up one).

## What it showed

- **Real APIs:** Directus (40 of the app's own token-signed API requests,
  replayed without credentials and with made-up tokens) gave nothing;
  Gitea's Swagger document puts a security requirement on every operation,
  public ones too, and its license and template lists answer without
  credentials: reported as `http.api.spec-security-mismatch` (low), not as
  missing authentication, since most of its other operations answer
  callers without credentials as well.
- **Descriptions that over-claim:** an operation is reported as missing
  authentication (high) only where the answer shows the scan's account, or
  most of the description's other operations that need credentials refuse a
  caller without them, and its name isn't one public by nature (status,
  health, version, templates, licenses).
