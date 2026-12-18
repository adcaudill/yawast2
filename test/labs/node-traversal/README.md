# Node.js traversal lab

For `apps.node-traversal` (CVE-2017-14849): Node.js 8.5.0's
`path.normalize` turns `../../../a/../../../../etc/passwd` into an
absolute path, so `express.static` (Express 4.15.5 here) serves any file.

| Port | Node.js | Expected |
|---|---|---|
| 9341 | 8.5.0 (vulhub's image) | `app.node.cve-2017-14849` |
| 9342 | 8.6.0 (the official image) | nothing |

`app/` is a small Express app serving `/static/`, built on each image.

```sh
docker compose -f test/labs/node-traversal/compose.yaml up -d --build
python3 test/labs/node-traversal/validate.py
docker compose -f test/labs/node-traversal/compose.yaml down
```

The climb works with k `..`, `a/..`, then k+1 `..`, for any k and any
depth of the static directory (tried here for k from 1 to 6); other
counts get a 404. The check sends two (k = 3 and 6) from each directory
the pages load assets from, and reads only `/etc/passwd`.
