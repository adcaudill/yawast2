# Remote file inclusion

PHP 8.3 with `allow_url_include` on (`rfi.ini`), which isn't PHP's
default, and pages that do and don't include their parameter:

| Page | Code | |
|---|---|---|
| `/page.php?page=` | `include($_GET['page'])` | vulnerable |
| `/suffix.php?page=` | `include($_GET['page'] . '.php')` | vulnerable |
| `/read.php?page=` | `file_get_contents()`, shown escaped (file reading, not inclusion) | path traversal, not RFI |
| `/safe.php?page=` | an allow-list | safe |

```sh
docker compose -f test/labs/rfi/compose.yaml up -d
yawast scan http://127.0.0.1:9050/ --checks 'recon.*,discovery.crawl,inject.rfi,inject.path-traversal'
docker compose -f test/labs/rfi/compose.yaml down
```

## Results

| Page | Found |
|---|---|
| `/page.php` | `inject.rfi` (data URL, certain), and `inject.path-traversal` |
| `/suffix.php` | `inject.rfi` (data URL, certain): the `.php` added lands after the code, as text |
| `/read.php` | `inject.path-traversal` only: it shows the data URL's code as text, and doesn't run it |
| `/safe.php` | nothing |

The payload is `data://text/plain,<?php echo strrev('…'); ?>`, with a random
reversed string, plain and base64. Only a page that runs the content shows
the string the right way round. Nothing is written to the server, and no
code beyond that `echo` runs.
