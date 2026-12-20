# Drupal JSON:API lab

Drupal 11 from the official images on PostgreSQL 16, each installed at
start by `install.php` (standard profile, its own database) with the
JSON:API module (read-only, as it ships: anonymous users read published
content) and one published article, for `apps.drupal-jsonapi`
(CVE-2026-9082).

| Port | Drupal | Expected |
|---|---|---|
| 10931 | 11.3.9 | `app.drupal.cve-2026-9082`, `app.drupal.cve-2026-154269` |
| 10932 | 11.3.10 | `app.drupal.cve-2026-154269` |
| 10943 | 11.4.14 | `app.drupal.cve-2026-154269` |
| 10944 | 11.4.15 | nothing |

```sh
docker compose -f test/labs/drupal-jsonapi/compose.yaml up -d
python3 test/labs/drupal-jsonapi/validate.py
docker compose -f test/labs/drupal-jsonapi/compose.yaml down -v
```

PostgreSQL's entity query condition (`core/modules/pgsql/src/EntityQuery/
Condition.php`) walks an IN condition's values with `foreach ($value as
$key => ...)` and puts `$key` into the placeholder's name; JSON:API builds
that array from `filter[x][condition][value][KEY]`. The check filters a
node collection by `title IN`, first with key `0` (answered), then with a
key holding a random marker and `)`: 11.3.9 answers 500 with PDO's
`SQLSTATE[HY093]` and the SQL, the marker in it; 11.3.10 renumbers the
keys (`array_values()`) and answers. One malformed query, refused by the
database. MySQL, MariaDB and SQLite sites aren't affected. The approach
follows the public reproduction lab, dinosn/drupal-sa-core-2026-004-lab.

**CVE-2026-154269** (before 10.6.24, 11.4.15, 11.5.1, 12.0.1): JSON:API's
filters reach fields past their access checks, among them paths through a
reference's meta property (`uid.meta.drupal_internal__target_id.entity...`),
which reach users' e-mail addresses and password hashes. The check filters
by `uid.meta.drupal_internal__target_id.entity.uuid` starting with a
random marker (no user's UUID does): every release before 11.4.15 answers
(200), 11.4.15 refuses the path (400, "Invalid nested filtering"). Firm;
nothing restricted is read. 11.4's standard profile no longer makes the
article type, so `install.php` makes it.
