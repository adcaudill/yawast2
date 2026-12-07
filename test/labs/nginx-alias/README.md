# nginx alias traversal lab

nginx serving an application's static files with `alias`, configured the
usual ways, for validating `http.alias-traversal` (the "off-by-slash"). The
application lives in `/srv/app`: its static files in `/srv/app/static`, and
beside them a `.env` and a `settings.py` with fake secrets, which only a
traversal reaches.

| Service | Port | Configuration |
|---|---|---|
| alias-vulnerable | 8975 | `location /static { alias /srv/app/static/; }` (no trailing slash on the location) |
| alias-fixed | 8976 | `location /static/ { alias /srv/app/static/; }` |
| alias-noslash | 8977 | `location /static { alias /srv/app/static; }` (neither has one) |
| root-not-alias | 8978 | `location /static/ { root /srv/app; }` |
| spa-fallback | 8979 | the fixed alias, and `try_files $uri /index.html` for everything else |
| alias-renamed | 8980 | `location /assets { alias /srv/app/static/; }` (the directory named unlike the location) |
| alias-unguessable | 8974 | `location /cdn { alias /srv/app/zx-build-7/; }` (a name the check doesn't guess) |

Each also serves `/media/` with a correct alias.

## Running it

```sh
docker compose -f test/labs/nginx-alias/compose.yaml up -d --build
python3 test/labs/nginx-alias/probe.py "$(which yawast)"
docker compose -f test/labs/nginx-alias/compose.yaml down
```

`probe.py` scans each service (`recon.root`, `discovery.crawl`,
`http.alias-traversal`) and compares the prefixes reported with
[expected.json](expected.json).

## What it showed

| service | found |
|---|---|
| alias-vulnerable | `/static../`, certain, through `/static../static/css/app.css` |
| alias-renamed | `/assets../`, certain, through `/assets../static/css/app.css` |
| alias-unguessable | `/cdn../`, firm, through `/cdn./css/app.css` |
| everything else | - |

- On alias-vulnerable, `/static../static/css/app.css` serves the
  stylesheet, and `/static../settings.py` and `/static../.env` serve the
  application's configuration: the location matches `/static..`, and the
  alias turns it into `/srv/app/static/..`. `/media/`, with the slash, isn't
  affected, nor is the deeper prefix `/static/css`.
- `/static./css/app.css` (a "." after the prefix) serves the stylesheet
  only where the location is matched without its slash onto an alias with
  one: that's the misconfiguration, whatever the alias's directory is
  named. The parent is then read back through `../` and the directory's
  name: the location's (`static`), or a usual one (`/assets../static/...`);
  for a name the check can't guess (`zx-build-7`), the finding is firm.
- The fixed alias, the alias without either slash, and `root` all answer
  404.
- The single-page app answers every path with its index page, which isn't
  the stylesheet: not reported (and the check's random-directory control
  would catch a server that served the file for any path).
- The check requests only files the site already serves: proving the
  traversal needs nothing from the parent directory.
