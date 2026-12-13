# Kimai: an IDOR in an API its pages don't share (CVE-2026-28685)

[Kimai](https://github.com/kimai/kimai) (Symfony, MySQL) before and after
[GHSA-v33r-r6h2-8wr7](https://github.com/kimai/kimai/security/advisories/GHSA-v33r-r6h2-8wr7)
(CVE-2026-28685): a team lead may read any team's invoice through the API's
`GET /api/invoices/{id}`, which checks only the role, while the web pages
check the customer.

| Port | Kimai | |
|---|---|---|
| 8681 | 2.50.0 | vulnerable |
| 8682 | 2.51.0 | fixed |

```sh
docker compose -f test/labs/kimai/compose.yaml up -d      # first start: a minute or two
python3 test/labs/kimai/setup.py                          # alice, bob, their teams, customers, invoices
python3 test/labs/kimai/snapshot.py kimai250 > before.txt
for p in 8681 8682; do
  YAWAST_LOGIN_PASSWORD=Alice-pass-12345 YAWAST_LOGIN_PASSWORD2=Bob-pass-12345 yawast scan http://127.0.0.1:$p/ \
    --level intrusive --login-user alice --login-user2 bob --login-url http://127.0.0.1:$p/en/login
done
python3 test/labs/kimai/snapshot.py kimai250 > after.txt && diff before.txt after.txt
docker compose -f test/labs/kimai/compose.yaml down -v
```

As the advisory's proof of concept has it: alice leads TeamA, whose customer
SecretCorp has an invoice; bob leads TeamB, whose customer BobCorp has one.
Both are team leads (`alice` / `Alice-pass-12345`, `bob` /
`Bob-pass-12345`), peers; `admin` / `Admin-pass-12345` is the super admin.
The setup marks the users' first-sign-in wizard done, and clears a forced
password change.

## How it's found

`auth.cross-account` compares what the site shows each account: alice's
invoice archive links her invoice (`/en/invoice/edit/<id>`), bob's doesn't.
The page itself refuses bob (403), so it isn't reported. The API document
(Stoplight Elements at `/api/doc`, the document in its script) describes
`GET /api/invoices/{id}`: the id the site shows only alice, filled into the
API's operation on the same kind of record, is served to bob the same as to
alice on 2.50.0 (firm), and refused (403) on 2.51.0.

## Several accounts

With roles, every account against every other: alice and bob (`user`, peers),
and `admin` (`admin`):

```yaml
auth:
  accounts:
    - {name: alice, role: user, form: {user: alice, password: Alice-pass-12345, url: /en/login}}
    - {name: bob, role: user, form: {user: bob, password: Bob-pass-12345, url: /en/login}}
    - {name: admin, role: admin, form: {user: admin, password: Admin-pass-12345, url: /en/login}}
```

On 2.50.0 it finds the CVE both ways: bob reading alice's invoice
(`/api/invoices/1`), and alice reading bob's (`/api/invoices/2`), which only
crawling as bob finds. The admin's pages, tried as alice and bob, gave
nothing: Kimai checks the role. On 2.51.0, nothing. The scans changed
nothing (the invoices, users, and teams as set up).

## What the audit fixed

- **A GET that changed an invoice's status.** The archive links
  `/en/invoice/change-status/<id>/canceled/<token>`; the crawler followed it
  and canceled alice's invoice. Held now: a path that sets a status
  (`change-status`, `set-state`) and `canceled`.
- **A field that locked the account.** The profile form's
  `user_edit[requiresPasswordReset]`, given a payload, turned on a forced
  password change, and every page then asked for one. A field that forces a
  new password or switches the account off isn't varied now.
- **Password changes weren't held.** Symfony's nested names
  (`user_password[plainPassword][first]`) weren't taken for password fields:
  every injection check posted to alice's password form (the passwords never
  matched, so it never changed).
- **Hundreds of tags.** Each new value in the timesheet form's `tags[]`
  made a tag, though the timesheet was refused: 350. A term field's new
  values count toward the creation budget now (25 a field).
- **CSRF findings that weren't.** The real token's submission failed too (a
  date it couldn't read), and Symfony checks the token with the fields:
  answered the same with any token. A form its own token can't submit isn't
  reported now.
- **The API wasn't found.** Its document is in the page's script, not in a
  file of its own. Read now.
- **Which cookie outlives signing out.** The session ends; Kimai's
  remember-me cookie (`KIMAI_REMEMBER`) doesn't, on either version: the
  finding now names it.
