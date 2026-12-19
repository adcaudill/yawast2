# Rails Accept lab

vulhub's Rails app for `apps.rails` (CVE-2019-5418): a controller that
renders a file with `render file:` lets the `Accept` header name the
template, so `Accept: ../../../../../../../../etc/passwd{{` reads any file.

| Port | Rails | Expected |
|---|---|---|
| 10341 | 5.2.2 (vulhub's image and recipe) | `app.rails.cve-2019-5418` (certain) |
| 10342 | 5.2.2.1 (the fix; the same app, its Rails gems updated) | nothing |

```sh
docker compose -f test/labs/rails-accept/compose.yaml up -d --build
python3 test/labs/rails-accept/validate.py
docker compose -f test/labs/rails-accept/compose.yaml down
```

The rendering page is `/robots`, which nothing links to: the scan starts
there. From the root, the check has only the welcome page, which doesn't
render a file. The generic `inject.path-traversal` doesn't send its
payloads in `Accept` (the `{{` that ends Rails' template glob is Rails'
own), so the dedicated check is the one that finds it.
