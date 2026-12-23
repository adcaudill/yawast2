# Sign-in, sign-up, reset, settings, and second-factor abuse lab

A small site (`app.py`, the standard library alone) with sign-up, sign-in,
password reset, account settings, an emailed sign-in code, and an
authenticator app with recovery codes: once with each of the weaknesses
below, once done right. Its mail goes to [Mailpit](https://github.com/axllent/mailpit),
whose POP3 the scan reads as its inbox.

| Port | |
|---|---|
| 9641 | vulnerable (`VULN=1`) |
| 9642 | fixed (`VULN=0`) |
| 9645 | vulnerable, a code emailed after the password (`EMAILCODE=1`) |
| 9646 | fixed, a code emailed after the password |
| 9647 | vulnerable; the scan sets up an authenticator app (`register: {totp: true}`) |
| 9648 | fixed; the same |
| 9649 | as 9647, but ten wrong codes lock the account, counted late and by `X-Forwarded-For` (`LATELIMIT=1`) |
| 9643 | Mailpit's web view |
| 9644 | Mailpit's POP3 (`scan` / `Scan-mail-12345`) |

| Weakness (vulnerable) | Done right (fixed) | Rule |
|---|---|---|
| The sign-in lockout (5 wrong passwords) checks the count, then the password (slowly), then counts | counted, under a lock, before the password is checked | `auth.lockout.race` |
| The lockout is kept by client address, from `X-Forwarded-For` | kept per account | `auth.lockout.header-bypass` |
| A reset link is checked, the password set, then the link marked used | checked and marked under a lock | `auth.password-reset.token-race` |
| Any number of reset emails | three per 20 seconds for an address | `auth.password-reset.no-rate-limit` |
| Signing up with a registered address says it's taken | answers as for a new one, and emails the owner | `auth.user-enum.registration` |
| An account signs in before its address is confirmed | refused until it is | `auth.registration.unverified-sign-in` |
| `next=` on the sign-in page goes anywhere | only to a path on the site (not `//` or `/\`) | `auth.login.open-redirect` |
| A changed address takes effect at once | once a link sent to it is followed | `auth.email-change.unconfirmed` |
| Addresses are compared with their case: `SCAN@LAB.TEST` is a new account | without | `auth.registration.case-duplicate` |
| The name given at sign-up goes into the confirmation email as typed | escaped | `auth.registration.email-markup` |
| Any number of wrong emailed codes (9645) | ten lock the account's sign-in (9646) | `auth.email-code.no-limit` |
| An emailed code works again, in another sign-in, and once another was sent | good once, for its own sign-in, until the next is sent | `auth.email-code.reusable`, `.not-bound`, `.superseded` |
| The prompt's page holds the emailed code | it doesn't | `auth.email-code.in-response` |
| The security page works before the code: the app can be turned off | only signed in | `auth.totp.bypass`, `auth.mfa.change-before-code` |
| The code step signs in with no code field, and as the account the form names | neither | `auth.mfa.code-not-checked`, `auth.mfa.other-account` |
| `/api/login` gives a token, and `/api/me` takes HTTP Basic, for the password alone | refused with a second factor on | `auth.mfa.other-way-in` |
| "Remember this device" is good for any account, and after a reset | for its account and password | `auth.mfa.trust-other-account`, `.trust-kept` |
| An app is set up without the password, by a wrong code, and leaves other sessions | the password first, the right code, and others end | `auth.mfa.setup-no-reauth`, `auth.totp.setup-unverified`, `auth.mfa.sessions-kept` |
| The session ID from before the code is kept | a new one | `auth.mfa.session-not-rotated` |
| New recovery codes leave the old ones good | void them | `auth.totp.old-recovery-codes` |
| Any number of wrong authenticator codes, and any password turns the app off | ten lock it, and the password is checked | `auth.totp.no-lockout`, `auth.totp.disable-without-reauth` |
| Ten wrong codes lock the account, counted late and by a made-up address (9649) | per account, at once (9648) | `auth.mfa.limit-bypass` |
| An authenticator code, or a recovery code, is checked, then recorded used a moment later (9647) | under a lock (9648) | `auth.totp.code-race`, `auth.totp.recovery-race` |

```sh
docker compose -f test/labs/auth-abuse/compose.yaml up -d
python3 test/labs/auth-abuse/validate.py "$(which yawast)"
docker compose -f test/labs/auth-abuse/compose.yaml down -v
```

`validate.py` scans the seven sites at once, registering an account on each
(`register: {count: 1}`, with `totp: true` on 9647 to 9649) at `--level
intrusive`, with the checks each pair is for, and checks the rules above:
each pair's on the vulnerable site, none on the fixed one. It needs Chrome
or Chromium and takes about ten minutes. The sites also have weaknesses the
lab isn't for (reset links built from the Host header, sessions kept after
a reset, no lockout on authenticator codes), which the scans report too.

## What it showed

- **The lockout race:** with Python's default listen backlog (5), a burst
  of 20 sign-ins reached the server in waves, and only 12 were checked
  before the lock; with a backlog of 128, all 20 were. A real server's
  backlog is far larger.
- **The fixed site** locks after five wrong passwords whether they come
  together or not; the made-up client address doesn't lift its lock (kept
  per account); and the reset check meets its limit on reset emails early
  on, waits it out as asked, and doesn't ask for more in a burst.
- **The account page and the sign-in form:** with the address change on
  the account page (an email field and the current password), the scan took
  the signed-in page for the sign-in form shown again; the change lives on
  `/settings`, as on most sites.
