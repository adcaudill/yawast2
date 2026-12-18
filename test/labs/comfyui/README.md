# ComfyUI lab

ComfyUI with ComfyUI-Manager (vulhub's images) for
`apps.comfyui-manager` (CVE-2025-67303): the manager's `config.ini` sits
in `user/default/`, which `/userdata/` reads and writes without
credentials.

| Port | ComfyUI-Manager | Expected |
|---|---|---|
| 10091 | 3.37 | `app.comfyui.cve-2025-67303` |
| 10092 | 3.39.1 (the configuration moved to a protected directory) | nothing (404) |

```sh
docker compose -f test/labs/comfyui/compose.yaml up -d
python3 test/labs/comfyui/validate.py
docker compose -f test/labs/comfyui/compose.yaml down
```

The check reads `/userdata/ComfyUI-Manager%2Fconfig.ini`; it doesn't
write it. 3.39.1's CRLF injection into the configuration (CVE-2026-22777)
isn't checked: showing it means changing the configuration.
