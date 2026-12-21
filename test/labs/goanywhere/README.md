# Fortra GoAnywhere MFT lab

GoAnywhere MFT 7.8.0 from VulnCheck's image, for `apps.goanywhere`. No
fixed release (7.8.4 or later) has an image.

| Port | GoAnywhere | Expected |
|---|---|---|
| 10978 | 7.8.0 | `app.goanywhere.cve-2025-10035` (firm) |

```sh
docker compose -f test/labs/goanywhere/compose.yaml up -d
python3 test/labs/goanywhere/validate.py
docker compose -f test/labs/goanywhere/compose.yaml down
```

The server is unlicensed, so `/goanywhere/auth/Login.xhtml` redirects to
`/goanywhere/license/Unlicensed.xhtml`. Like every GoAnywhere page, it's
titled with the version (`<title>GoAnywhere 7.8.0`).

Both CVEs come from that version, because their proofs are the attacks
(deserialization in the licensing servlets):
- CVE-2025-10035: fixed in 7.8.4, and in 7.6.3 on the long-term line.
- CVE-2023-0669: fixed in 7.1.2. This server reports only the first.
