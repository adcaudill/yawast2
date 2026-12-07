# Apache httpd path traversal lab

Apache httpd 2.4.49 (CVE-2021-41773), 2.4.50 (CVE-2021-42013, the
incomplete fix), and 2.4.51 (fixed), for validating `apps.apache.traversal`.
The official images, with the server's root directory allowed (`Require all
granted` on `<Directory />`) and `mod_cgi` loaded where noted.

| Service | Port | httpd | Setup |
|---|---|---|---|
| apache-2449 | 8903 | 2.4.49 | root allowed |
| apache-2449-cgi | 8904 | 2.4.49 | root allowed, `mod_cgi` |
| apache-2449-default | 8905 | 2.4.49 | as shipped (`Require all denied` on `/`) |
| apache-2450 | 8906 | 2.4.50 | root allowed, `mod_cgi` |
| apache-2450-nocgi | 8908 | 2.4.50 | root allowed |
| apache-2451 | 8907 | 2.4.51 | root allowed, `mod_cgi` |

The CGI services run any program on the container: everything binds to
127.0.0.1.

## Running it

```sh
docker compose -f test/labs/apache-traversal/compose.yaml up -d --build
python3 test/labs/apache-traversal/probe.py "$(which yawast)"
docker compose -f test/labs/apache-traversal/compose.yaml down
```

`probe.py` scans each service (`recon.root`, `apps.apache.traversal`) and
compares the CVE and what was shown with [expected.json](expected.json).

## What it showed

| service | found |
|---|---|
| apache-2449 | CVE-2021-41773: `/etc/passwd` read |
| apache-2449-cgi | CVE-2021-41773: code execution (a shell printed the sum of two random numbers) |
| apache-2449-default | - |
| apache-2450 | CVE-2021-42013: code execution |
| apache-2450-nocgi | CVE-2021-42013: `/etc/passwd` read |
| apache-2451 | - |

- The traversal works from an alias, not the document root: from
  `/cgi-bin/` (the stock `ScriptAlias`), while `/`, `/docs/`, and `/icons/`
  (not aliased in the official image; distributions alias it) were refused
  (403). The check tries `/cgi-bin/` and `/icons/`.
- 2.4.49 takes `.%2e`, `%2e%2e`, and `%%32%65`; 2.4.50 only `%%32%65`;
  2.4.51 refuses all three (400). As shipped, 2.4.49 refuses them too (403):
  the root directory is denied.
- With `mod_cgi`, `/etc/passwd` through `/cgi-bin/` is run, not read (500),
  so the check posts a shell script that only echoes a sum instead; without
  it, `/cgi-bin/` serves files, and `/etc/passwd` is read. A GET of `/bin/sh`
  downloads the binary: the check never sends one.
- A full scan reports nothing else about it (`inject.path-traversal` tests
  parameters, not the path).
