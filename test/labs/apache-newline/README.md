# Apache newline lab

vulhub's upload page (MIT; `httpd/CVE-2017-15715`: a blocklist of PHP
extensions, the stored name taken from a form field) on two PHP images,
built from `app/`, for `http.upload`.

| Port | Apache | Expected |
|---|---|---|
| 10856 | 2.4.10 (vulhub's PHP 5.5 image) | `http.upload.executed` under `.php` and a newline (CVE-2017-15715) |
| 10857 | 2.4.x current (`php:8.2-apache`) | nothing executed |

```sh
docker compose -f test/labs/apache-newline/compose.yaml up -d --build
python3 test/labs/apache-newline/validate.py
docker compose -f test/labs/apache-newline/compose.yaml down
```

Apache's `<FilesMatch "\.php$">` (the PHP images' handler) matches a name
ending `.php` and a newline: `$` matches before a final newline (httpd
2.4.0 to 2.4.29). The page's `name` field names the stored file (its
default is `evil.php`), so `http.upload` now sets a text field holding a
file name to the upload's name too, and tries `.php\n` there (a part's
`filename` can't carry the newline); the stored file is fetched as
`.php%0a` and runs. Both releases also report the other upload findings
(the page restricts nothing else).
