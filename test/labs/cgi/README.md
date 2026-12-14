# CGI and Apache httpd: Shellshock, Optionsbleed, sample scripts

| Port | Target | |
|---|---|---|
| 9190 | Apache with `/cgi-bin/status.cgi` under bash 4.3 as released, built from GNU's source | CVE-2014-6271 and CVE-2014-6278 |
| 9191 | the same with bash 4.3 patches 1-26 | CVE-2014-6278 only |
| 9192 | the same under the image's patched bash | safe |
| 9193 | httpd 2.4.27; `.htaccess` files in `/`, `/a/` to `/d/` each `<Limit>` a method httpd doesn't know | Optionsbleed |
| 9194 | httpd 2.4.28, the same files | safe |

All three bash servers also run Apache's stock `printenv` and `test-cgi`.
The 2.4.27 and 2.4.28 images run `test-cgi` as shipped.

```sh
docker compose -f test/labs/cgi/compose.yaml up -d --build
python3 test/labs/cgi/optionsbleed/warmup.py 9193 120   # traffic: see below
python3 test/labs/cgi/optionsbleed/warmup.py 9194 400
for p in 9190 9191 9192 9193 9194; do
  yawast scan http://127.0.0.1:$p/ --checks 'recon.*,discovery.crawl,discovery.files,apps.shellshock,http.optionsbleed'
done
docker compose -f test/labs/cgi/compose.yaml down
```

## Results

| Port | Found |
|---|---|
| 9190 | `app.bash.shellshock` (User-Agent, CVE-2014-6271) |
| 9191 | `app.bash.shellshock` (Referer, CVE-2014-6278) |
| 9192 | nothing |
| 9193 | `http.apache.optionsbleed`: firm, certain, or tentative, by how much traffic it has had (below) |
| 9194 | nothing, after the same traffic |
| all | `http.files.cgi-env` (`printenv` or `test-cgi`) |

Notes:

- Optionsbleed needs traffic. Each `.htaccess` registers its unknown
  method into a table, keyed by a string that's freed after the request.
  When other requests have overwritten the freed name, the next request
  registers it again. Past 64 entries, methods' bits wrap onto real
  methods, and the freed names join the Allow header. A busy server gets
  there by itself; `warmup.py` stands in for that traffic, with requests
  of varied sizes. A fresh server shows nothing. After about 30 to 90
  rounds, Allow holds empty entries (firm), then leaked bytes (certain).
  Once the table is full (`AH01610` in the log), the leaked bytes are
  rarely printable, and httpd answers every OPTIONS with a 500
  (`AH02430: Response header 'Allow' ... contains invalid characters`).
  That shows as tentative: affected version, every OPTIONS failed, GET
  works.
- The table's names come from `.htaccess` files of different contents
  in several directories. With one file, each request rebuilds the same
  pool layout and writes the same name back at the same address, so
  nothing leaks.
- On bash 4.3 patch 26, a refused CVE-2014-6271 definition in one header
  stops bash importing the others, so CVE-2014-6278 is sent in a request
  of its own.
- Not Cookie for the payloads: HTTP clients (yawast's included) rebuild
  the Cookie header from name=value pairs, and a function definition
  isn't one.
