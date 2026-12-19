# H2O lab

H2O-3 from the official images (its REST API on 54321, no authentication
as it ships), for `apps.h2o`.

| Port | H2O-3 | Expected |
|---|---|---|
| 10794 | 3.40.0.4 | `app.h2o.cve-2023-6038`, `app.h2o.cve-2024-5550` |
| 10795 | 3.46.0.7 | `app.h2o.cve-2024-5550` |

```sh
docker compose -f test/labs/h2o/compose.yaml up -d
python3 test/labs/h2o/validate.py
docker compose -f test/labs/h2o/compose.yaml down
```

- **CVE-2024-5550.** `/3/Typeahead/files?src=/etc/pass` lists the
  server's files that start so (`/etc/passwd`), for anyone, on every
  release.
- **CVE-2023-6038.** `/3/ImportFiles?path=/etc/passwd` imports any file
  as a frame (`nfs://etc/passwd`), and `/3/ParseSetup` returns its first
  lines. 3.46 refuses the path ("access denied"). The check deletes the
  frame after (`DELETE /3/Frames/nfs:%2F%2Fetc%2Fpasswd`: the name escaped
  once, in the path as is).

Each server has a network of its own: H2O nodes that see each other try
to form one cluster, and with different versions both exit ("H2O version
mismatch").
