# Drupal 7 lab

Drupal 7 for `apps.drupalgeddon` (CVE-2014-3704): the database layer
expands an array argument's keys into SQL unescaped, and the login form
passes `name[]` to a query.

| Port | Drupal | Expected |
|---|---|---|
| 10031 | 7.31 (vulhub's image) | `app.drupal.cve-2014-3704` |
| 10032 | 7.32 (7.32 extracted over vulhub's image; `fixed/`) | nothing |

Each installs itself on first start (`install.php`, as drush
site-install does: the minimal profile) into its own database on one
MySQL 5.5.

```sh
docker compose -f test/labs/drupal7/compose.yaml up -d --build
python3 test/labs/drupal7/validate.py
docker compose -f test/labs/drupal7/compose.yaml down -v
```

The check posts the login form `name[0 or updatexml(0,concat(0x7e,(select
a*b)),0)#]`: the product comes back in MySQL's XPath error, which Drupal 7
shows. A read-only expression; no one signs in.

The generic `inject.sqli` doesn't find it, and isn't expected to: the
injection is in a PHP array key (`name[0 OR ...]`), which Drupal's
database layer expands into the query, not in a value; the generic checks
inject values. `apps.drupalgeddon` is its detection.
