# Debug output and tools left on

Real debug tooling, configured the way it's left on servers.

| Port | App | Tool |
|---|---|---|
| 9200 | Django 5.1 | django-debug-toolbar 4.4, `SHOW_TOOLBAR_CALLBACK` showing it to everyone |
| 9201 | Laravel (current), `APP_DEBUG=true` | barryvdh/laravel-debugbar and itsgoingd/clockwork |
| 9202 | Symfony (current), `APP_ENV=dev` | symfony/profiler-pack |
| 9203 | PHP 8.3 | ccampbell/chromephp and firephp/firephp-core logging to the browser |
| 9204 | Sinatra | rack-mini-profiler, `authorization_mode = :allow_all` |
| 9205 | Django 5.1, `DEBUG` off | the toolbar installed, not shown |

```sh
docker compose -f test/labs/debug-tools/compose.yaml up -d --build
for p in 9200 9201 9202 9203 9204 9205; do yawast scan http://127.0.0.1:$p/ --checks 'recon.*,discovery.crawl,http.debug'; done
docker compose -f test/labs/debug-tools/compose.yaml down
```

## Results

| Port | Found |
|---|---|
| 9200 | `http.debug.data-readable` (Django Debug Toolbar: its SettingsPanel, by the page's store ID) |
| 9201 | `http.debug.data-readable` twice: Clockwork (`/__clockwork/<id>`) and PHP DebugBar (`/_debugbar/open?op=get&id=`) |
| 9202 | `app.symfony.profiler` (the profile at `X-Debug-Token-Link`) |
| 9203 | `http.debug.log-headers` twice: ChromeLogger (2 entries) and FirePHP (2 messages) |
| 9204 | `http.debug.data-readable` (MiniProfiler's results, by `X-MiniProfiler-Ids`) |
| 9205 | nothing |

Notes:

- FirePHP sends its `X-Wf-*` headers only to a client announcing the
  extension (an `X-FirePHP-Version` header, or `FirePHP/` in the
  User-Agent), so the check asks the target once with that header. Reading
  the responses alone never sees it.
- Django Debug Toolbar sends no header: it's recognized in the page
  (`id="djDebug"`), and its store ID and panel URL are read from the
  toolbar's attributes.
- Laravel and Symfony are built at their current releases: Composer refuses
  the pinned 11.x and 7.1 for their security advisories.
