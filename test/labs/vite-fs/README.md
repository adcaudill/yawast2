# Vite /@fs/ lab

Vite dev servers exposed to the network (`--host`), for the `/@fs/`
bypasses in `apps.vite-files`: files outside the project, which
`/@fs/etc/passwd` refuses (403), served anyway.

| Port | Vite | CVE-2025-30208 (`?raw??`) | CVE-2025-32395 (`#` in the path) |
|---|---|---|---|
| 9161 | 6.2.2 | yes | yes |
| 9162 | 6.2.3 | | yes |
| 9163 | 6.2.5 | | yes |
| 9164 | 6.2.6 | | |

`app/` is the `vite` lab's project. Each server installs its Vite at
start.

```sh
docker compose -f test/labs/vite-fs/compose.yaml up -d
python3 test/labs/vite-fs/validate.py
docker compose -f test/labs/vite-fs/compose.yaml down
```

Vite refuses HEAD for these paths, so the check reads `/etc/passwd`:
`/@fs/etc/passwd?raw??`, and `/@fs/<dir>/#/../…/etc/passwd`, where `<dir>`
is the first entry of the allow list Vite's 403 page names (the `#` sent
as written; Node passes it on).
