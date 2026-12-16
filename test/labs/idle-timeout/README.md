# Session idle timeout lab

For the opt-in `auth.idle-timeout` check (NIST SP 800-53 AC-12, SC-10;
OWASP ASVS V7.3.1): a small sign-in app (`app.py`, the standard library
alone), twice.

| Port | Sessions | Expected (`--idle-timeout 1m`) |
|---|---|---|
| 9601 | end after 30 seconds without a request | not reported |
| 9602 | never end on their own | `auth.session.idle-timeout` |

```sh
docker compose up -d
./validate.py /path/to/yawast
docker compose down
```

Sign in as `alice`, password `lab-password`. `validate.py` needs Chrome or
Chromium, since the sign-in is a form, and takes about a minute and a half.
