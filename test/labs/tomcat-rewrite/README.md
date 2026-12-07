# Tomcat RewriteValve lab

Tomcat's RewriteValve with rules that copy a query parameter into the path,
for validating `apps.tomcat.rewrite` (CVE-2025-55752). Every service runs
the same application ([rewrite.config](rewrite.config)) on a different
release.

| Service | Port | Tomcat |
|---|---|---|
| rewrite-9 | 8941 | 9.0.108 (vulnerable) |
| rewrite-9-fixed | 8942 | 9.0.109 |
| rewrite-10 | 8943 | 10.1.44 (vulnerable) |
| rewrite-10-fixed | 8944 | 10.1.45 |
| rewrite-11 | 8945 | 11.0.10 (vulnerable) |
| rewrite-11-fixed | 8946 | 11.0.11 |

The application:

| Request | Rule |
|---|---|
| `/download?file=report.txt` | `RewriteCond %{QUERY_STRING} ^file=(.*)$`, `RewriteRule ^/download$ /files/%1` |
| `/page?name=about` | the same into `/pages/%1.html` (a suffix added) |
| `/manual?doc=install.txt` | the same into `/docs/guide/%1` (two directories down) |
| `/image?img=logo.png` | `^img=([A-Za-z0-9_-]+\.png)$`: only safe characters |
| `/view/report.txt` | `^/view/(.*)$` to `/files/$1`: a path, no query |
| `/read.jsp?f=report.txt` | no rule: the JSP reads `/files/` + `f` with `getResourceAsStream`, its own traversal |

`WEB-INF/web.xml` holds a fake secret, so a read shows.

## Running it

```sh
docker compose -f test/labs/tomcat-rewrite/compose.yaml up -d --build
python3 test/labs/tomcat-rewrite/probe.py "$(which yawast)"
docker compose -f test/labs/tomcat-rewrite/compose.yaml down
```

`probe.py` scans each service once per parameter (`--param`) with
`recon.root`, `discovery.crawl`, and `apps.tomcat.rewrite`, and prints the
depth and payload that read `/WEB-INF/web.xml`. It exits non-zero when
anything differs from [expected.json](expected.json).

## What it showed

| parameter | 9.0.108, 10.1.44, 11.0.10 | 9.0.109, 10.1.45, 11.0.11 |
|---|---|---|
| `file` | `%2e%2e/WEB-INF/web.xml;` | - |
| `name` (suffix added) | `%2e%2e/WEB-INF/web.xml;` | - |
| `doc` (two directories down) | `%2e%2e/%2e%2e/WEB-INF/web.xml;` | - |
| `img` (safe characters only) | - | - |
| `f` (the application's own traversal) | - | - |

- On a vulnerable release, `%2e%2e/` in the parameter survives the
  rewrite's normalization (which ran before decoding: the fix swapped the
  two), and `/files/../WEB-INF/web.xml` isn't refused, as Tomcat's
  `/WEB-INF/` check only looks at the start of the path. `%2e%2e%2f` works
  as well; double encoding (`%252e`) doesn't.
- Plain `../` is normalized away first and refused (404): that's the
  control that tells this flaw from an application that reads any file.
- The depth must be exact: one directory too many climbs out of the
  application, which Tomcat refuses (500), so the check tries one to four.
- A trailing `;` makes Tomcat drop the rest of the segment as a path
  parameter, so a suffix the rule adds (`.html`) doesn't get in the way, as
  in the finder's proof of concept.
- Rules that rewrite only the path aren't affected: the path is decoded and
  normalized before the valve sees it.
- `read.jsp` serves `WEB-INF/web.xml` for plain `../WEB-INF/web.xml` (an
  application's own traversal), but not for the check's payload, whose `;`
  it keeps in the name: not reported as this CVE. Nothing else reports it
  either: `inject.path-traversal` looks for `/etc/passwd` and `win.ini`,
  which a servlet context's resources can't reach.
