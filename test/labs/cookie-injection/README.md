# Request input in Set-Cookie

Pages that remember a preference from the query string in a cookie, by
hand and through each framework's cookie API.

| Port | App | Pages |
|---|---|---|
| 9195 | PHP 8.3 | `/raw.php?theme=` (`header('Set-Cookie: theme=' . $_GET['theme'] ...)`), `/setcookie.php?lang=` (`setcookie()`), `/allowlist.php?lang=` (only en, de, fr) |
| 9196 | Flask 3.1 | `/prefs?theme=` (`set_cookie`) |
| 9197 | Express 4 | `/prefs?theme=` (`res.cookie`), `/raw?theme=` (`setHeader` by hand) |

```sh
docker compose -f test/labs/cookie-injection/compose.yaml up -d --build
for p in 9195 9196 9197; do yawast scan http://127.0.0.1:$p/ --checks 'recon.*,discovery.crawl,inject.crlf'; done
docker compose -f test/labs/cookie-injection/compose.yaml down
```

## Results

| Page | Found |
|---|---|
| 9195 `/raw.php`, 9197 `/raw` | `inject.cookie.attribute`: the semicolon and an attribute came back in Set-Cookie |
| 9195 `/setcookie.php` | `inject.cookie.reflected`: PHP percent-encodes the semicolon |
| 9196 `/prefs` | `inject.cookie.reflected`: Werkzeug quotes the value, and escapes the semicolon inside the quotes |
| 9197 `/prefs` | `inject.cookie.reflected`: `encodeURIComponent` |
| 9195 `/allowlist.php` | nothing |
