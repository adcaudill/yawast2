# Drupal lab

Drupal 8 for `apps.drupal` (CVE-2018-7600, Drupalgeddon2): 8.5.0 (vulhub's
image) and 8.5.1 (the official image), each installed on first start by
`install.php` (Drupal's own `install_drupal()`, as drush runs it): the
standard profile on SQLite, whose registration form has the user picture
upload the exploit's AJAX request needs (the minimal profile answers "The
specified #ajax callback is empty or not callable").

| Port | Drupal | Expected |
|---|---|---|
| 9931 | 8.5.0 | `app.drupal.cve-2018-7600` |
| 9932 | 8.5.1 | nothing |

```sh
docker compose -f test/labs/drupal/compose.yaml up -d   # installs on first start
python3 test/labs/drupal/validate.py
docker compose -f test/labs/drupal/compose.yaml down
```

The check's #post_render callback is `sprintf`, on a markup of a marker
and `%%s-%s`; the response carries `<marker>-%s-Array`, which the request
doesn't. (`printf` works too, but prints before the response's JSON.) No
one is registered.
