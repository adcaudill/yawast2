# Password Pusher: an authenticated scan of a Rails app with a rate limit

[Password Pusher](https://github.com/pglombardo/passwordpusher) 1.50 (Ruby
on Rails, Devise accounts, pushes of text, files, and URLs that expire after
so many days or views, an Administrate dashboard) on PostgreSQL, for an
authenticated scan as its admin. It limits each client to 120 requests a
minute (Rack::Attack), as shipped.

```sh
docker compose -f test/labs/pwpush/compose.yaml up -d
# THROTTLE_MINUTE=100000 THROTTLE_SECOND=10000 docker compose ... up -d: no limit, a quick scan
docker compose -f test/labs/pwpush/compose.yaml exec -T pwpush sh -c 'cd /opt/PasswordPusher && bundle exec rails runner /seed.rb'
docker compose -f test/labs/pwpush/compose.yaml exec -T pwpush sh -c 'cd /opt/PasswordPusher && bundle exec rails runner /snapshot.rb' > before.txt
YAWAST_LOGIN_PASSWORD=Scan-pass-12345 yawast scan http://127.0.0.1:9005/ --level intrusive \
  --enable inject.dom.browser --login-user scan@example.com --login-url http://127.0.0.1:9005/users/sign_in --trace trace.jsonl
docker compose -f test/labs/pwpush/compose.yaml exec -T pwpush sh -c 'cd /opt/PasswordPusher && bundle exec rails runner /snapshot.rb' > after.txt
diff before.txt after.txt
docker compose -f test/labs/pwpush/compose.yaml down -v
```

Accounts: `scan@example.com` / `Scan-pass-12345` (admin) and
`alice@example.com` / `Alice-pass-12345`. Seeded pushes:
`lab-admin-push`, `lab-alice-push` (passwords, 50 views each), and
`lab-url-push`. `snapshot.rb` prints the users (admin, confirmed, locked),
whether the seeded pushes expired or were deleted, and counts of everything
else, which may grow (a scan makes pushes, as the app is for).

## Results

What the lab found and fixed (see the changelog):

- **The rate limit blinded the scan.** It refused 8,757 of the first scan's
  11,252 requests within seconds, and the checks compared their payloads
  with the "Too Many Requests" page: a Windows file "included" (certain), on
  Linux. The client now pauses as the target asks, slows to half the rate,
  sends the request again, and climbs back slowly. A scan at the shipped
  limit sends about 2 requests a second (26,540 requests, 223 refused and
  retried, 217 minutes).
- **Pushes expired by viewing.** Every GET of a push is one of its views:
  338 GETs (each payload, each locale) expired the seeded pushes, as a scan
  of a real instance would expire its users' secrets. A page that counts
  down its own views, or is deleted once read, is viewed once now.
- **`win.ini` in a field's name.** `file_push[files][]` holds `[files]`:
  `win.ini`'s sections count only on a line of their own.
- **Smuggling's slow probes.** Puma, behind nothing, waits on an unfinished
  chunk: the smuggling check spent 11 of the scan's minutes repeating that
  wait. It tells a server alone from a front end and a server first now.

Password Pusher 1.50 has no injection a scan found. Findings: the session
cookie still valid after signing out (Rails' cookie store), the Referer
reflected in the admin's "Back" link, pages naming the account cacheable
with revalidation (`no-cache`), the visitor's address in the admin's user
form, X-Runtime, and missing headers.
