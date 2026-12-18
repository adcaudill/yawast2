# Sonatype Nexus Repository lab

Nexus Repository 3 for `apps.nexus-traversal` (CVE-2024-4956): a path of
encoded slashes and dot segments reaches any file.

| Port | Nexus | Expected |
|---|---|---|
| 9231 | 3.68.0 (vulhub's image) | `app.nexus.cve-2024-4956` |
| 9232 | 3.69.0 (the official image) | nothing; its version (the `Server` header) rules the check out |

```sh
docker compose -f test/labs/nexus/compose.yaml up -d
python3 test/labs/nexus/validate.py
docker compose -f test/labs/nexus/compose.yaml down
```

Nexus takes a few minutes to start. The check asks for
`/%2F%2F%2F%2F%2F%2F%2F..%2F…etc%2Fpasswd`, sent as written.
