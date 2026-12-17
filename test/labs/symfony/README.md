# Symfony fragments lab

Real Symfony apps (the current skeleton, prod mode) for
`http.symfony-fragment`: the fragment handler (`/_fragment`) renders any
controller a URL signed with `APP_SECRET` names, so a known secret runs
code.

| Port | Fragments | APP_SECRET | Expected |
|---|---|---|---|
| 9831 | on | `ThisTokenIsNotSoSecretChangeIt` (Symfony Standard Edition's) | `http.symfony.known-secret` |
| 9832 | on | random | nothing |
| 9833 | off (the skeleton's default) | `ThisTokenIsNotSoSecretChangeIt` | nothing: there's no handler to sign for |

```sh
docker compose -f test/labs/symfony/compose.yaml up -d --build
python3 test/labs/symfony/validate.py
docker compose -f test/labs/symfony/compose.yaml down
```

The check asks for `/_fragment` unsigned (403 with fragments on, 404
off), then signs fragment URLs naming a controller that doesn't exist with
each known secret. The right one gets past the signature check to
Symfony's missing-controller error (500), twice with different names, while
the same URL with a wrong signature is refused: no controller runs.
