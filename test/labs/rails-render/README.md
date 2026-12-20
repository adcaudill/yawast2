# Rails render lab

One-file Rails apps for the generic path traversal checks:

- `app/config.ru`: a page that renders the template a query parameter
  names (`render params[:template]`), as applications did before
  CVE-2016-0752, built on Ruby 2.3;
- `app-glob/config.ru`: a globbing route, `get "/docs/*action"`, whose
  actions have no methods, so Rails renders the template the action names
  (CVE-2014-0130), built on Ruby 2.1 and served by Puma.

| Port | Rails | Expected |
|---|---|---|
| 10879 | 4.2.5 | `inject.path-traversal` on `template` (CVE-2016-0752) |
| 10880 | 4.2.5.1 | nothing |
| 10904 | 4.0.4 (globbing route) | `http.static-traversal` under `/docs/` (CVE-2014-0130) |
| 10905 | 4.0.5 (globbing route) | nothing |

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

Before 4.0.5 (and 3.2.18), an implicit render takes the action from a
globbing route as given, so `/docs/../../../../etc/passwd` renders the
file; 4.0.5 refuses action names that aren't plain. The static traversal
check finds it climbing from the site's own `/docs/` directory. WEBrick
refuses such paths itself ("bad URI"), so this app runs on Puma, as
production Rails did.
