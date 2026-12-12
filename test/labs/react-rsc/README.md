# React Server Components: typed array misframing (CVE-2026-126187)

A Next.js App Router app, built and started as in production, whose
`/report` and `/report-edge` pages render a client component given two
typed arrays on one 8 KB buffer (one spanning it, one a 4 KB view into it)
and the request's `q`: the shape
[CVE-2026-126187](https://github.com/react/react/security/advisories/GHSA-xqc2-xf4c-x3h3)
needs. `/report-edge` uses the edge runtime.

| Port | Next.js | React (its copy) | |
|---|---|---|---|
| 9121 | 16.4.0 | 19.3.0-canary-278794d7-20261002 | vulnerable |
| 9122 | 16.4.1 | 19.3.0-canary-278794d7-20261002, patched | fixed |

Next patched its copy of React in place on the day of the fix: 16.4.0 and
16.4.1 (and 15.5.27 and 15.5.28) carry the same React version string, and
only the second of each pair has the fix ("Cannot transport a detached
buffer"). So yawast judges Next by Next's own version
(`window.next={version:"16.4.0",appDir:!0}` in its client code).

```sh
docker compose -f test/labs/react-rsc/compose.yaml up -d   # npm install and next build take a few minutes
for p in 9121 9122; do
  yawast scan http://127.0.0.1:$p/ --checks 'recon.*,discovery.crawl,js.libraries,apps.react-rsc-transport'
done
docker compose -f test/labs/react-rsc/compose.yaml down
```

`apps.react-rsc-transport` reports 9121 (certain) and not 9122. Fetched as
Next's client router does (`RSC: 1`, then its `_rsc` redirect), 9121's
`/report-edge?q=<marker>` payload has

```
14:o2000,AAAA...(8192 bytes)15:o1000,8:["$","main",null,{"children":[..."<marker>"...
```

the second array's row declares 4096 bytes and carries none: the reader
takes the rows after it, the marker among them, for its data. Its server
render, which reads the same rows, fails: the HTML page answers 500. Next's
Node runtime (`/report`) writes both arrays whole on both versions.
Nothing is injected; the marker is an ordinary query value.

Without a misframed response, an affected version is reported tentatively
(Next.js 15.0.0 to 15.5.27 and 16.0.0 to 16.4.0 on the App Router; for other
frameworks, React DOM in the advisory's ranges).
