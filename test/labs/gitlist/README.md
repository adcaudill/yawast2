# GitList lab

GitList (vulhub's recipe, MIT; one example repository under `/data`),
built from `app/`, for `apps.gitlist`.

| Port | GitList | Expected |
|---|---|---|
| 10864 | 0.6.0 | `app.gitlist.cve-2018-1000533` (firm) |
| 10865 | 1.0.0 | nothing |

```sh
docker compose -f test/labs/gitlist/compose.yaml up -d --build
python3 test/labs/gitlist/validate.py
docker compose -f test/labs/gitlist/compose.yaml down
```

The code search passes the query to `git grep` through `escapeshellarg`,
which keeps it one argument but lets it be an option. The check posts
`/<repo>/tree/<a>/search` a query of `--open-files-in-pager=sleep n;`,
timed against controls. With the query an option, git reads the path's
segment where the branch goes as its pattern, and runs the pager only for
a pattern that matches, so the check uses common letters (`a`, `e`) there,
not the branch (`master` matched nothing here).
