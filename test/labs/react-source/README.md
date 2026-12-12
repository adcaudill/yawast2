# React Server Functions: source code exposure (CVE-2025-55183)

A Next.js App Router app, built and started as in production, with a Server
Function that stringifies its argument (`greet(name)` returns
`` `Hello, ${name}!` ``), the precondition for
[CVE-2025-55183](https://github.com/vercel/next.js/security/advisories/GHSA-w37m-7fhw-fmv9).

| Port | Next.js | |
|---|---|---|
| 9131 | 16.0.8 | vulnerable |
| 9132 | 16.0.9 | fixed |

```sh
docker compose -f test/labs/react-source/compose.yaml up -d   # npm install and next build take a few minutes
for p in 9131 9132; do
  yawast scan http://127.0.0.1:$p/ --level dangerous --checks 'recon.*,discovery.crawl,js.libraries,apps.react-source'
done
docker compose -f test/labs/react-source/compose.yaml down
```

`greet` called (`Next-Action: <id>`, from `createServerReference("<id>", ...)`
in the client code):

| argument | 16.0.8 | 16.0.9 |
|---|---|---|
| `["ywMARK"]` | `Hello, ywMARK!` | `Hello, ywMARK!` |
| multipart `0=["$F1"]`, `1={"id":"<id>","bound":null}` | `Hello, async function c(a){return console.log("greet",21),{message:...}}!` | an error |
| the same with `$h1` | an error | `Hello, function () { [omitted code] }!` |

(`21` is the length of the lab's stand-in secret, which the bundler
inlined.) At `--level dangerous`, `apps.react-source` reports 9131 (certain)
and not 9132, keeping the source's length and first characters, not the
source. Below it, Server Functions aren't called, and 9131 is reported
tentatively by its version.

The app needs `typescript` installed: Next 16.0.8's build fails without it
(`The "id" argument must be of type string`).
