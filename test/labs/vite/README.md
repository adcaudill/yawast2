# Vite: dev servers exposed to the network (CVE-2026-140097)

Four Vite dev servers started with `--host`, the precondition for
[CVE-2026-140097](https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7)
(the `__vite-browser-external` virtual module writes the module id from the
URL into its code unescaped):

| Port | Vite | |
|---|---|---|
| 9101 | 6.4.5 | vulnerable |
| 9102 | 6.4.6 | fixed |
| 9103 | 8.3.6, Rolldown 1.2.16 | vulnerable |
| 9104 | 8.3.7 | fixed |

On Vite 8 the flaw is in Rolldown, and 8.3.6 accepts any Rolldown 1.2.x from
1.2.16: installed today it gets the fixed 1.2.19, so the lab pins 1.2.16.

```sh
docker compose -f test/labs/vite/compose.yaml up -d
for p in 9101 9102 9103 9104; do
  yawast scan http://127.0.0.1:$p/ --checks 'recon.*,discovery.crawl,apps.vite-external'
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
