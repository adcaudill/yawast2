# WebSocket authentication lab

For `http.websocket` (a socket's credential, its URL, what it sends) and
`auth.sessions` (sockets after sign-out): a small site (`app.py`, the
standard library alone, WebSockets included) whose `/app` page opens three
sockets, twice: once with the weaknesses below, once done right. Sign in as
`alice@example.com` / `lab-password-123`. Every socket checks the Origin,
so cross-site hijacking isn't what's found here.

| Port | |
|---|---|
| 9671 | vulnerable (`VULN=1`) |
| 9672 | fixed (`VULN=0`) |

| Socket | Weakness (9671) | Done right (9672) | Rule |
|---|---|---|---|
| `/ws/notify` | takes any session cookie of the right form (HMAC-signed), ended sessions too | looks the session up | `auth.session.websocket-after-sign-out` |
| `/ws/notify` | its greeting has the account's `password_hash` | no hash | `http.websocket.secret-field` |
| `/ws/feed` | the token in its URL (`?access_token=`) | the token in its first message | `http.websocket.token-in-url` |
| `/ws/feed` | any token taken | only the page's | `auth.websocket.fake-credential` |
| `/ws/inbox` | the token in its first message, never checked | checked | `auth.websocket.unauthenticated` |

```sh
docker compose -f test/labs/websocket-auth/compose.yaml up -d
python3 test/labs/websocket-auth/validate.py "$(which yawast)"
docker compose -f test/labs/websocket-auth/compose.yaml down
```

`validate.py` scans both sites at once, signed in through the form, with
`auth.login`, `discovery.crawl`, `http.websocket`, and `auth.sessions`, and
checks each rule on its socket (and that the token is masked wherever a
finding shows the feed's URL). It needs Chrome or Chromium: the page opens
the sockets, and the scan records what they send and receive.

## What it showed

- **A token in a finding's location:** http.websocket's cross-site
  hijacking findings showed a socket's URL as the page opened it, a token in
  its query too; the WebSocket checks now mask credentials in the socket
  URLs they show.
