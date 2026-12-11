# Vite: dev servers exposed to the network

Vite dev servers started with `--host`, the precondition for three
advisories:

- [CVE-2026-140097](https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7):
  the `__vite-browser-external` virtual module writes the module id from the
  URL into its code unescaped (`apps.vite-external`);
- [CVE-2026-39363](https://github.com/vitejs/vite/security/advisories/GHSA-p9ff-h696-f583):
  the HMR WebSocket's `fetchModule` reads files with no `server.fs` check
  (`apps.vite-files`);
- [CVE-2026-39364](https://github.com/vitejs/vite/security/advisories/GHSA-v2wj-q39q-566r):
  `server.fs.deny` files (`.env`) served with `?raw` (`apps.vite-files`);
- [CVE-2023-34092](https://github.com/vitejs/vite/security/advisories/GHSA-353f-5xf4-qw67):
  the same files served at a doubled slash, `//.env` (`apps.vite-files`).

| Port | Vite | 140097 | 39363 | 39364 | 34092 |
|---|---|---|---|---|---|
| 9101 | 6.4.5 | vulnerable | | | |
| 9102 | 6.4.6 | | | | |
| 9103 | 8.3.6, Rolldown 1.2.16 | vulnerable | | | |
| 9104 | 8.3.7 | | | | |
| 9105 | 7.3.1 | vulnerable | vulnerable | vulnerable | |
| 9106 | 7.3.2 | vulnerable | | | |
| 9107 | 6.4.1 | vulnerable | vulnerable | | |
| 9108 | 6.4.2 | vulnerable | | | |
| 9109 | 4.3.8 | vulnerable | | | vulnerable |
| 9110 | 4.3.9 | vulnerable | | | |

Each project has a `.git/HEAD`; for CVE-2026-39364 and CVE-2023-34092, put
an `.env` in one (`docker compose exec vite7-files-vulnerable sh -c 'echo
LAB=1 > /srv/.env'`, likewise `vite4-slash-vulnerable`).
yawast reports exactly the table's vulnerable cells.

On Vite 8 the flaw is in Rolldown, and 8.3.6 accepts any Rolldown 1.2.x from
1.2.16: installed today it gets the fixed 1.2.19, so the lab pins 1.2.16.

```sh
docker compose -f test/labs/vite/compose.yaml up -d
for p in 9101 9102 9103 9104; do
  yawast scan http://127.0.0.1:$p/ --checks 'recon.*,discovery.crawl,apps.vite-*'
done
docker compose -f test/labs/vite/compose.yaml down
```

`apps.vite-external` reports 9101 and 9103 (`app.vite.cve-2026-140097`) and
not 9102 or 9104, with three requests to each server beyond the crawl: the
client (`/@vite/client`), and the virtual module with a backtick in its id,
twice. A vulnerable server's answer:

```js
throw new Error(`Module "ywasnsspkl`ywsuwqreau" has been externalized ...`)
```

a fixed one's:

```js
const path = "ywasnsspkl`ywsuwqreau"
throw new Error(`Module "${path}" has been externalized ...`)
```

Nothing is read from the server's files and nothing is evaluated: the
module is only returned to the scanner.

`apps.vite-files` reads no file either. Over the WebSocket (subprotocol
`vite-hmr`, no `Origin`, so no token), it asks `fetchModule` for
`file:///yw<random>?raw`, which doesn't exist: a vulnerable server answers
`ENOENT: no such file or directory, open 'file:///yw<random>'`, a fixed one
`fetchModule is disabled in this environment`. For `.env`, it sends HEAD
requests (no body): `/.env` is refused (403), and `/.env?raw` and
`/.env?import&raw` answered 200 `text/javascript` only where vulnerable.
Nonexistent files fall through to the app's page, so a missing `.env` is
skipped, not reported. For the doubled slash, `HEAD //.env` answered 200
with something other than HTML (the file, not the app's page) where `/.env`
is refused. Vite 4 answers a request that accepts `text/html` (a page's
Accept) with `index.html`, even for `/@vite/client`: the checks fetch
modules with `Accept: */*`, as a browser's scripts do.
