# In-band server-side request forgery

Pages that fetch the URL they're given and show something of it, and a
fake cloud metadata service at 169.254.169.254, on a Docker network with
that link-local subnet. It serves AWS IMDSv1's index with made-up values,
and nothing under `iam/`.

| Port | App | Pages |
|---|---|---|
| 9060 | Python (Flask, requests, urllib) | `/preview` (shows the body), `/webhook` (shows only the outcome, or the error), `/filtered` (refuses `127.0.0.1`, `localhost`, `169.254.169.254` by string), `/reader` (urllib: `file:` too), `/safe` (an allow-list) |
| 9061 | PHP 8.3 | `/fetch.php` (`file_get_contents`, shown), `/curl.php` (cURL: the outcome or its error) |
| 9062 | Node.js 22 (fetch) | `/img` (an image proxy returning the body), `/safe/img` |

```sh
docker compose -f test/labs/ssrf/compose.yaml up -d --build
for p in 9060 9061 9062; do yawast scan http://127.0.0.1:$p/ --checks 'recon.*,discovery.crawl,inject.ssrf'; done
docker compose -f test/labs/ssrf/compose.yaml down
```

## Results

| Page | Found |
|---|---|
| 9060 `/preview` | `inject.ssrf` (loopback: the app on 127.0.0.1:8000), `inject.ssrf.cloud-metadata` |
| 9060 `/webhook` | `inject.ssrf` (connection error, firm) |
| 9060 `/filtered` | `inject.ssrf.cloud-metadata` with the address written in decimal (`2852039166`), past its filter |
| 9060 `/reader` | `inject.ssrf` (`file:///etc/passwd`), `inject.ssrf.cloud-metadata` |
| 9060 `/safe` | nothing |
| 9061 `/fetch.php` | `inject.ssrf` (`file:`), `inject.ssrf.cloud-metadata` |
| 9061 `/curl.php` | `inject.ssrf` (connection error: `cURL error 7`) |
| 9062 `/img` | `inject.ssrf` (loopback, 127.0.0.1:3000), `inject.ssrf.cloud-metadata` |
| 9062 `/safe/img` | nothing |

Notes:

- The target's own address (127.0.0.1:9060) isn't the app's address in
  its container (port 8000). So the loopback address is tried on the
  target's port and on the ports applications commonly listen on behind a
  proxy (80, 8080, 8000, 3000, 5000, 8888).
- `/filtered`'s own default value is `https://example.com/`, so the
  outside page (IANA's example domain) shows on its baseline and can't
  prove a fetch there. The metadata finding covers it.
