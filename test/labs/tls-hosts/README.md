# Application hosts lab

An application spread across four HTTPS hosts, for `--tls-hosts all` and
`tls.hosts.inconsistent`. The names are under `localtest.me`, whose names
resolve to 127.0.0.1.

| Host | TLS | Expected with `--tls-hosts all` |
|---|---|---|
| `app.localtest.me:9561` | TLS 1.2 and 1.3, ECDHE-AES-GCM | the target |
| `api.localtest.me:9562` (the page's script) | the same | scanned, not inconsistent |
| `static.localtest.me:9563` (an image) | also TLS 1.0 and 1.1, and a CBC suite | scanned, inconsistent, with its own findings |
| `login.localtest.me:9564` (the form's action) | TLS 1.3 alone | scanned, inconsistent |
| `cdn.jsdelivr.net` (a script) | a third party | listed in `http.origins`, not scanned |

```sh
docker compose up -d --build
./validate.py /path/to/yawast
docker compose down
```
