# Sign-in lockout, password reset, and sign-up abuse lab

A small site (`app.py`, the standard library alone) with sign-up, sign-in,
and password reset, twice: once with each of the weaknesses below, once
done right. Its mail goes to [Mailpit](https://github.com/axllent/mailpit),
whose POP3 the scan reads as its inbox.

| Port | |
|---|---|
| 9641 | vulnerable (`VULN=1`) |
| 9642 | fixed (`VULN=0`) |
| 9643 | Mailpit's web view |
| 9644 | Mailpit's POP3 (`scan` / `Scan-mail-12345`) |

| Weakness (9641) | Done right (9642) | Rule |
|---|---|---|
| The sign-in lockout (5 wrong passwords) checks the count, then the password (slowly), then counts | counted, under a lock, before the password is checked | `auth.lockout.race` |
| The lockout is kept by client address, from `X-Forwarded-For` | kept per account | `auth.lockout.header-bypass` |
| A reset link is checked, the password set, then the link marked used | checked and marked under a lock | `auth.password-reset.token-race` |
| Any number of reset emails | three per 20 seconds for an address | `auth.password-reset.no-rate-limit` |
| Signing up with a registered address says it's taken | answers as for a new one, and emails the owner | `auth.user-enum.registration` |
| An account signs in before its address is confirmed | refused until it is | `auth.registration.unverified-sign-in` |

```sh
docker compose -f test/labs/auth-abuse/compose.yaml up -d
python3 test/labs/auth-abuse/validate.py "$(which yawast)"
docker compose -f test/labs/auth-abuse/compose.yaml down -v
```

`validate.py` scans both sites at once, registering an account on each
(`register: {count: 1}`), with `auth.login`, `auth.password-reset`,
`auth.lockout`, and `auth.account-lifecycle` at `--level intrusive`, and
checks the six rules above: all on 9641, none on 9642. It needs Chrome or
Chromium and takes about four minutes. Both sites also have weaknesses the
lab isn't for (reset links built from the Host header, sessions kept
after a reset), which the scans report too.

## What it showed

- **The lockout race:** with Python's default listen backlog (5), a burst
  of 20 sign-ins reached the server in waves, and only 12 were checked
  before the lock; with a backlog of 128, all 20 were. A real server's
  backlog is far larger.
- **The fixed site** locks after five wrong passwords whether they come
  together or not; the made-up client address doesn't lift its lock (kept
  per account); and the reset check meets its limit on reset emails early
  on, waits it out as asked, and doesn't ask for more in a burst.
