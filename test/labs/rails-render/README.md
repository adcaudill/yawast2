# Rails render lab

A one-file Rails app (`app/config.ru`) whose page renders the template a
query parameter names (`render params[:template]`), as applications did
before CVE-2016-0752, for the generic `inject.path-traversal`. Built from
`app/` on Ruby 2.3.

| Port | Rails | Expected |
|---|---|---|
| 10879 | 4.2.5 | `inject.path-traversal` on `template` (CVE-2016-0752) |
| 10880 | 4.2.5.1 | nothing |

```sh
docker compose -f test/labs/rails-render/compose.yaml up -d --build
python3 test/labs/rails-render/validate.py
docker compose -f test/labs/rails-render/compose.yaml down
```

Before 4.2.5.1 (and 4.1.14.1, 3.2.22.1), `render` given a path that
climbs out of `app/views` renders any file: `../../../../etc/passwd`
comes back, and a log file holding ERB runs it. The fix refuses template
names outside the view paths. The generic check already finds this;
the lab confirms it. `rails-html-sanitizer` and Loofah are pinned to
releases of the time (later ones need a Nokogiri Ruby 2.3 can't run).
