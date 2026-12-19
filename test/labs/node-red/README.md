# Node-RED dashboard lab

Node-RED 2.2.2 (no editor credentials, as it ships) with
node-red-dashboard and a flow with one dashboard widget, for the generic
`http.static-traversal` (CVE-2021-3223).

| Port | node-red-dashboard | Expected |
|---|---|---|
| 10750 | 2.26.1 | `http.static-traversal` through `/ui_base/js/` |
| 10751 | 2.26.2 | nothing |

```sh
docker compose -f test/labs/node-red/compose.yaml up -d --build
python3 test/labs/node-red/validate.py
docker compose -f test/labs/node-red/compose.yaml down
```

The dashboard serves its widgets' files at `/ui_base/`, which decoded
`..%2f` after choosing the file: `/ui_base/js/..%2f..%2f...etc%2fpasswd`.
Nothing links to `/ui_base/` (the dashboard's page at `/ui/` loads from
`/ui/js/`, which is safe), so the product endpoints catalog names
`/ui_base/js` and `/ui_base/css` as directories for the dashboard; it is
recognized on the editor's page (`<title>Node-RED`) by asking `/ui/`.
