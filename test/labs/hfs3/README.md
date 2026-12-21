# HFS 3 lab

Rejetto's HTTP File Server 3 from npm, with an admin account and no
explicit `cookie_sign_keys` (as it ships), built from `app/`, for
`apps.hfs` (CVE-2026-61500).

| Port | HFS | Expected |
|---|---|---|
| 10952 | 3.2.0 | `app.hfs.cve-2026-61500` (firm) |
| 10953 | 3.2.1 | nothing |

```sh
docker compose -f test/labs/hfs3/compose.yaml up -d --build
python3 test/labs/hfs3/validate.py
docker compose -f test/labs/hfs3/compose.yaml down
```

From 3.0.0 up to 3.2.1, HFS signs session cookies with a key drawn from
`Math.random` unless `cookie_sign_keys` is set, and its login hands out
other outputs of the same generator: recovering its state forges an
administrator's session. That recovery is the attack, so the check reads
the release from the `Server` header HFS sends (`HFS 3.2.0 <build date>`):
firm. HFS 2's CVEs (CVE-2014-6287, CVE-2024-23692) need its Windows
build, which these labs don't run.
