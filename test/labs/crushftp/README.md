# CrushFTP lab

CrushFTP 11 from VulnCheck's images (CrushFTP's own start at 11.5.5), for
`apps.crushftp`.

| Port | CrushFTP | Expected at safe | Expected at intrusive |
|---|---|---|---|
| 10972 | 11.3.0 (web build 660, 2025-03-13) | `app.crushftp.cve-2025-31161`, `app.crushftp.cve-2025-54309` (firm) | `cve-2025-31161` certain, `cve-2025-54309` firm |
| 10973 | 11.3.3 (web build 743, 2025-06-18) | `app.crushftp.cve-2025-54309` | the same |
| 10974 | 11.5.5 (build hidden) | nothing | nothing |

```sh
docker compose -f test/labs/crushftp/compose.yaml up -d
python3 test/labs/crushftp/validate.py
docker compose -f test/labs/crushftp/compose.yaml down
```

**CVE-2025-31161** is proven at `--level intrusive`:
1. The check makes up a `CrushAuth` cookie, with `c2f` set to its last
   four characters, and confirms that `getUsername` with it fails.
2. It sends `Authorization: AWS4-HMAC-SHA256 Credential=crushadmin/`
   with that cookie. 11.3.0 drops the connection without answering, but
   the cookie is now crushadmin's session.
3. `getUsername` with the same cookie and no header now answers
   `crushadmin`.
4. The check signs that session out (`command=logout`, through the
   safety rules' allowance for a session the check made itself). A
   `getUsername` afterwards fails again.

11.3.3 and 11.5.5 never make a session.

**From the build date** (any level): the login page's scripts carry the
web build and its date (`?v=11.W.660-2025_03_13_07_52`).
- CVE-2025-31161 is reported for builds up to 11.3.0's own date. The fix
  (10.8.4, 11.3.1) came days later, and its exact date isn't known.
- CVE-2025-54309 (AS2 validation without the DMZ proxy) is reported for
  builds before July 2025. Its fixes (10.8.5, 11.3.4_23) shipped then,
  and its proof is a race.

Newer builds hide the date (11.5.5: `?v=w08j-a11u`).

CVE-2024-4040 (fixed in 10.7.1 and 11.1.0) predates every image here.
