# PHP-CGI lab

For `apps.php-cgi` (CVE-2012-1823): PHP run as CGI before 5.3.12 and 5.4.2
passes a query string without `=` to php-cgi as its command line.

| Port | PHP | Expected |
|---|---|---|
| 9861 | 5.4.1 as CGI (vulhub's image) | `app.php.cve-2012-1823`: `/index.php?-s` shows the page's source |
| 9862 | 7.4 under Apache's mod_php | nothing: its version rules the check out, and run anyway, `?-s` is an ordinary query string |

Both serve `www/index.php`, a greeting.

```sh
docker compose -f test/labs/php-cgi/compose.yaml up -d
python3 test/labs/php-cgi/validate.py
docker compose -f test/labs/php-cgi/compose.yaml down
```

`-s` only shows the script's source (highlighted); the check runs nothing.
