# phpMyAdmin file inclusion lab

phpMyAdmin with "config" authentication (no login), to validate the
generic `inject.path-traversal` against CVE-2018-12613: `index.php`
includes the page `target` names once its allow list passes, and the list
checks only what comes before a `?`.

| Port | phpMyAdmin | Expected |
|---|---|---|
| 10281 | 4.8.1 (vulhub's image and `config.inc.php`) | `inject.path-traversal` on `target`, certain |
| 10282 | 4.8.2 (fixed, the official image) | nothing |

The scans start at `index.php?target=db_sql.php`. The check keeps the
allowed page and adds `?/../../(...)/etc/passwd` (and `%3f`, for apps that
decode the value again): the allow list sees `db_sql.php`, and PHP's
include resolves the climb from there. That payload is general (an allow
list cut at `?`), not phpMyAdmin's own; the check gained it for this CVE.

```sh
docker compose -f test/labs/phpmyadmin-lfi/compose.yaml up -d
python3 test/labs/phpmyadmin-lfi/validate.py
docker compose -f test/labs/phpmyadmin-lfi/compose.yaml down
```
