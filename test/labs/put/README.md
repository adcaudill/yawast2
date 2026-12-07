# PUT lab

Servers that let anyone write files with PUT, the same behind a password or
as shipped, and servers that answer PUT as if it worked without storing
anything, for validating `http.put`.

| Service | Port | What |
|---|---|---|
| nginx-dav | 8911 | nginx, `dav_methods PUT DELETE` on `/uploads/` only |
| nginx-dav-auth | 8912 | the same behind `auth_basic` |
| apache-dav | 8913 | Apache httpd, `Dav On` for `/webdav/` |
| apache-dav-auth | 8914 | the same with `AuthType Basic` |
| nginx-default | 8915 | nginx as shipped |
| apache-default | 8916 | Apache httpd as shipped |
| fake-created | 8917 | Express: PUT answers 201 and stores nothing; every GET is the app's index |
| fake-echo | 8918 | Express: PUT answers 200 with the body and stores nothing |
| tomcat-writable | 8919 | Tomcat 11, `readonly=false` on the default servlet |
| tomcat-default | 8910 | Tomcat 11 as shipped |

## Running it

```sh
docker compose -f test/labs/put/compose.yaml up -d --build
python3 test/labs/put/probe.py "$(which yawast)"
docker compose -f test/labs/put/compose.yaml down
```

`probe.py` scans each service (`recon.root`, `discovery.crawl`,
`http.put`, `--level intrusive`), lists the writable directories reported,
and looks in the writable servers' document roots for files the scan left.
It exits non-zero when anything differs from [expected.json](expected.json).

## What it showed

| service | writable |
|---|---|
| nginx-dav | `/uploads/` |
| apache-dav | `/webdav/` |
| tomcat-writable | `/` |
| everything else | - |

- nginx and Apache allow writes in one directory, not the root: the check
  tries the crawled directories (named like uploads first), not only the
  target's, which the earlier opt-in probe did and missed both.
- With a password, the PUT is refused (401): not reported.
- The two Express apps answer PUT with success, but a GET never returns the
  file's random string: not reported. A check that trusted the status
  would have reported both.
- Tomcat writes anywhere: reported once, at `/`, not again for `/docs/`.
- Every test file was deleted (DELETE works on all three writable
  servers); none were left.
