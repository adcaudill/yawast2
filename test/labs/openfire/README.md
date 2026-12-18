# Openfire lab

Openfire's admin console (set up, on the embedded database) for
`apps.openfire` (CVE-2023-32315): `/setup/` pages need no session, and
`%u002e%u002e` from there reaches any console page.

| Port | Openfire | Expected |
|---|---|---|
| 9441 | 4.7.4 (vulhub's image) | `app.openfire.cve-2023-32315` |
| 9442 | 4.7.5 (vulhub's recipe, `app/`; its one-time access token removed) | nothing: its version (on the login page) rules the probe out, and the path is sent to sign in |

`app/` builds for the host's architecture: Openfire is Java, and its
tarball doesn't unpack under amd64 emulation on arm64 hosts.

```sh
docker compose -f test/labs/openfire/compose.yaml up -d --build
python3 test/labs/openfire/validate.py
docker compose -f test/labs/openfire/compose.yaml down
```

The check reads `/login.jsp` (Openfire and its version), confirms
`/log.jsp` is sent to sign in, and asks for
`/setup/setup-s/%u002e%u002e/%u002e%u002e/log.jsp`, sent as written. It
keeps the page's title, not the log. (Decorated console pages answer
that path with an error, as no user is signed in; the log viewer isn't
decorated.)

## Generic checks

`http.forbidden-bypass` doesn't find CVE-2023-32315: the console's pages
redirect to sign in, so they count as refused, but the way past is
`%u002e%u002e` out of `/setup/setup-s/`, a directory nothing links to,
written in an encoding only this flaw needs. The dedicated check is the
one that finds it.
