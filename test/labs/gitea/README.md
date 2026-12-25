# Gitea: an authenticated scan of a server-rendered Go app

[Gitea](https://github.com/go-gitea/gitea) 1.21 (Go; pages rendered on the
server with CSRF tokens in its forms, an admin area, webhooks, and a REST
API described by OpenAPI at `/swagger.v1.json`), on SQLite, for an
authenticated scan as its administrator.

```sh
docker compose -f test/labs/gitea/compose.yaml up -d
python3 test/labs/gitea/setup.py            # scanadmin and alice, repositories, issues, a pull request, a wiki page
python3 test/labs/gitea/snapshot.py > before.txt
YAWAST_LOGIN_PASSWORD=Scan-pass-12345 YAWAST_LOGIN_PASSWORD2=Alice-pass-12345 yawast scan http://127.0.0.1:8997/ \
  --level intrusive --enable inject.dom.browser --login-user scanadmin --login-url http://127.0.0.1:8997/user/login \
  --login-user2 alice
python3 test/labs/gitea/snapshot.py > after.txt && diff before.txt after.txt
docker compose -f test/labs/gitea/compose.yaml down -v
```

Accounts: `scanadmin` / `Scan-pass-12345` (administrator) and `alice` /
`Alice-pass-12345`, the second account (`--login-user2`): a user, never the
administrator, who may see everything. The admin has a private repository
(`admin-private`) alice is refused. Webhooks may only reach external hosts, and mail is off.
`snapshot.py` prints users, organizations, repositories (settings,
branches, webhooks, deploy keys, collaborators, topics; commits on main,
the README, releases, tags, labels, milestones, and wiki pages), the admin's tokens,
keys, emails, and OAuth applications, and the issues and pull requests (its
lists show the first 50: compare the originals by number).

### Two-factor sign-in

`enroll_totp.py` turns on TOTP for alice through Gitea's settings pages and
prints the secret. Then sign in as alice with it:

```sh
GITEA_TOTP=$(python3 test/labs/gitea/enroll_totp.py)
cat > totp.yaml <<'YAML'
target: http://127.0.0.1:8997/
auth:
  accounts:
    - name: alice
      form: {user: alice, password: Alice-pass-12345, url: /user/login, totp: {env: GITEA_TOTP}}
YAML
yawast scan --config totp.yaml
```

The scan signed in through Gitea's passcode page (`second_factor: totp` in
the `auth.session` observation). `auth.sessions` signed in again with the
next time step's code, since Gitea refuses one already used.

## Results

As of yawast 0.16.0 in development: about 30 minutes, 290,000 requests;
372 API operations read from the OpenAPI document. Gitea validates what
it's sent and has no injection a scan should find; nothing was changed
(see below for what was added).

What the lab found and fixed (see the changelog):

- **Safety.** The first scan archived both repositories, closed the pull
  request, reset the admin's queue settings 2,000 times, and added
  webhooks (about 25 a repository, and 23 system hooks, each of which then
  sends requests wherever the scan's value pointed), an OAuth application,
  organizations, and repositories. Held now: a resource's or the admin
  area's settings (the account's own profile is still tested), webhooks
  and OAuth applications, archiving, closing, merging, transferring,
  forking, and requests that set `archived`, `visibility`, or
  `is_admin`.
- **130 false positives.** Gitea's footer reports how long the page took
  ("Template: 1ms"), which differed between identical requests: SQL,
  NoSQL, LDAP, and code injection compared pages that differed only there.
  Times are left out of comparisons now. The few left (the file editor,
  the one-time flash cookie) answered by turn: conditions are confirmed in
  the reverse order too.
- **The API wasn't tested.** Gitea's Swagger UI names its document in an
  attribute (`data-source`), which wasn't read.

Added, by design (`--destructive` isn't needed for it): issues and pull
requests, one per injection request into the API's create operations
(about 650), a few repositories, and labels, milestones, and wiki pages (at
most 25 through one form).

**The second audit** (the access-control checks, with alice as the second
account) found what the injection checks did to alice's repository, which
the administrator may edit, and that the snapshot didn't show:

- **Commits.** The file editor's, upload's, and patch forms committed
  payloads (28 commits; the README gone); the release form would tag. Held
  now: forms with a commit message, a tag's name, or a new branch's name.
- **Records past the budget.** 80 labels, 81 milestones, and 60 wiki pages,
  where 25 is the cap: Gitea's forms lead back to the list, or to the page
  by its title, which the budget didn't count. Counted now.
- **A settings form submitted as a sign-in.** Its decoy fields
  (`_autofill_dummy_username`, `_password`) made user enumeration take it
  for one: 52 submissions. Decoys don't count now, nor do held forms.
- **Bypasses that weren't.** Admin pages alice (and a visitor) were refused
  were retried as the administrator, and served: 20 false "access rule
  bypassed". Only the scan's own refusals are retried now.
- **A create form switched.** `/repo/create`'s defaults made second-order
  SQL injection take it for an edit form. Paths that create create now.

After the fixes: nothing committed, tagged, or branched; at most 25 records
a form (now only with `--max-records 25`); alice is refused the admin's private repository, and nothing is
reported.
