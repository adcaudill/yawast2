# Vite RSC plugin: server function import (CVE-2025-67489)

`@vitejs/plugin-rsc`'s starter example (from
[vite-plugin-react](https://github.com/vitejs/vite-plugin-react), MIT, at
`plugin-rsc@0.5.5`, its dependencies pinned to Vite 7.2.7 and plugin-react
5.1.2) on Vite's dev server, started with `--host`, for
[CVE-2025-67489](https://github.com/vitejs/vite-plugin-react/security/advisories/GHSA-j76j-5p5g-9wfr):
on the dev server, a server function's id from the request goes to
`import()` as is.

| Port | plugin-rsc | |
|---|---|---|
| 9111 | 0.5.5 | vulnerable |
| 9112 | 0.5.6 | fixed |

```sh
docker compose -f test/labs/vite-rsc/compose.yaml up -d   # npm install takes a minute
for p in 9111 9112; do
  yawast scan http://127.0.0.1:$p/ --checks 'recon.*,discovery.crawl,apps.vite-*'
done
docker compose -f test/labs/vite-rsc/compose.yaml down
```

`apps.vite-rsc` reports 9111 (`app.vite.cve-2025-67489`), not 9112. It
calls two server functions by the starter's convention (`POST /_.rsc`, the
id in `x-rsc-action`, body `[]`):

| id | 0.5.5 | 0.5.6 |
|---|---|---|
| `/yw<random>.js#...` (doesn't exist) | 500, `Internal Server Error` | 500, `Internal Server Error` |
| `node:path#sep` (a string) | 500, an RSC payload: `TypeError: action.apply is not a function` | 500, `Internal Server Error` |

The server's console says why: 0.5.5 `Failed to load url /yw...`, 0.5.6
`invalid server reference`. Nothing runs: `sep` isn't a function, and no
`data:` URL is sent. The same servers, Vite 7.2.7, also show
CVE-2026-140097 and CVE-2026-39363 (`apps.vite-external`,
`apps.vite-files`), found from the RSC page's browser entry.
