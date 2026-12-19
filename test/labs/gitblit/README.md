# Gitblit lab

Gitblit GO from the official images (its own Jetty 9.2; HTTPS on 8443
with a self-signed certificate, where plain HTTP redirects), for the
generic `http.static-traversal` (CVE-2022-31268).

| Port | Gitblit | Expected |
|---|---|---|
| 10776 | 1.9.3 | `http.static-traversal`, `webinf-empty-segment` (`/<directory>//../WEB-INF/web.xml`) |
| 10777 | 1.10.0 | nothing |

```sh
docker compose -f test/labs/gitblit/compose.yaml up -d   # amd64 only: emulated on Apple silicon
python3 test/labs/gitblit/validate.py
docker compose -f test/labs/gitblit/compose.yaml down
```

The advisory's path is `/resources//../WEB-INF/web.xml`; any top-level
directory works (`/bootstrap//../`, `/octicons//../`): the `../` is
resolved against the empty segment, so the path stays under the
directory as far as the protection of `WEB-INF` can tell, and reaches the
deployment descriptor. The check's `WEB-INF` probe (on Java, after
`/WEB-INF/web.xml` itself is refused) now also tries the form after the
site's own top-level directories.
