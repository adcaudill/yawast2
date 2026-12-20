# Nostromo lab

Nostromo's nhttpd 1.9.6, built from `app/` (from the source
[bleubyte/nostromo_nhttpd](https://github.com/bleubyte/nostromo_nhttpd)
keeps: nazgul.ch, upstream, no longer answers), for the generic
`http.static-traversal` (CVE-2019-16278).

| Port | nhttpd | Expected |
|---|---|---|
| 10902 | 1.9.6 | `http.static-traversal` (`/.%0d./…/etc/passwd`) |
| 10903 | 1.9.6 with `app/fixed.patch` | nothing |

```sh
docker compose -f test/labs/nostromo/compose.yaml up -d --build
python3 test/labs/nostromo/validate.py
docker compose -f test/labs/nostromo/compose.yaml down
```

nhttpd decodes the request, then looks for `/../` in it: `/.%0d./` decodes
to `/.\r./`, which passes. It then copies the request line with libmy's
`strcutl`, which drops every `\r`, and the path climbs out of the
document root (the same path to `/bin/sh`, posted, runs a shell; the
check reads `/etc/passwd`). The static traversal check gained this form
of `../`.

1.9.7's source isn't reachable any more (nor Debian's packages of it), so
the fixed side is 1.9.6 with its check moved to the request line as cut
(`app/fixed.patch`, one line: `strstr(line, …)` for `strstr(header, …)`),
which refuses the climb with 400.
