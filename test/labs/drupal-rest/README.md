# Drupal REST lab

Drupal 8 from the official images, each installed at start by
`install.php` (standard profile, SQLite) and set up as a site taking
content over REST: the HAL, Serialization and RESTful Web Services
modules, nodes over REST in `hal_json` (GET, POST and PATCH; anonymous
users may read content, not create it), and one published article. For
`apps.drupal-rest` (CVE-2019-6340).

| Port | Drupal | Expected |
|---|---|---|
| 10913 | 8.6.9 | `app.drupal.cve-2019-6340` |
| 10914 | 8.6.10 | nothing |

```sh
docker compose -f test/labs/drupal-rest/compose.yaml up -d
python3 test/labs/drupal-rest/validate.py
docker compose -f test/labs/drupal-rest/compose.yaml down
```

Before 8.6.10 (and 8.5.11), REST denormalizes a request's body, and a
link field's `options` with it, which it unserializes as PHP, before it
checks the user may write. The check posts `/node` (then patches
`/node/1`) a shortcut whose link options are a serialized Guzzle
`FnStream` with `_fn_close` set to `phpinfo`: destroyed, it calls
`phpinfo()`, whose output comes back ahead of the 403. A control with an
empty array in its place shows none. phpinfo takes no arguments and
changes nothing, and the request is refused, so no node is created.

Only writes reach it in 8.6: GETs go through `handleRaw`, which never
reads a body, so a site that only publishes content over REST isn't
exposed.
