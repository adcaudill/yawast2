# Appweb lab

Embedthis Appweb 7.0.1 (vulhub's image) for `apps.digest-bypass`
(CVE-2018-8715): digest (and form) authentication lets a request through
on an `Authorization` header naming a user and nothing else.

| Port | Authentication | Expected |
|---|---|---|
| 9281 | digest (`appweb-digest.conf`, vulhub's) | `app.digest-auth-bypass` |
| 9282 | basic (`appweb-basic.conf`, the same with `AuthType basic`) | nothing |

There's no fixed Appweb to build (7.0.3's source isn't published); the
flaw doesn't reach basic authentication, which is this lab's negative.

```sh
docker compose -f test/labs/appweb/compose.yaml up -d
python3 test/labs/appweb/validate.py
docker compose -f test/labs/appweb/compose.yaml down
```

Appweb names itself in no header, so the check runs wherever a page
answered 401 with a Digest challenge, asking again with
`Authorization: Digest username=admin` (and `root`).
