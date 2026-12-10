# Gitea: an authenticated scan of a server-rendered Go app

[Gitea](https://github.com/go-gitea/gitea) 1.21 (Go; pages rendered on the
server with CSRF tokens in its forms, an admin area, webhooks, and a REST
API described by OpenAPI at `/swagger.v1.json`), on SQLite, for an
authenticated scan as its administrator.

```sh
docker compose -f test/labs/gitea/compose.yaml up -d
python3 test/labs/gitea/setup.py            # scanadmin and alice, repositories, issues, a pull request, a wiki page
python3 test/labs/gitea/snapshot.py > before.txt
YAWAST_LOGIN_PASSWORD=Scan-pass-12345 yawast scan http://127.0.0.1:8997/ --level intrusive \
  --enable inject.dom.browser --login-user scanadmin --login-url http://127.0.0.1:8997/user/login
python3 test/labs/gitea/snapshot.py > after.txt && diff before.txt after.txt
docker compose -f test/labs/gitea/compose.yaml down -v
```

Accounts: `scanadmin` / `Scan-pass-12345` (administrator) and `alice` /
`Alice-pass-12345`. Webhooks may only reach external hosts, and mail is off.
`snapshot.py` prints users, organizations, repositories (settings,
branches, webhooks, deploy keys, collaborators, topics), the admin's tokens,
keys, emails, and OAuth applications, and the issues and pull requests (its
lists show the first 50: compare the originals by number).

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
(about 650), and a few repositories.
