# Gradio lab

vulhub's one-interface Gradio app for `apps.gradio-files`.

| Port | Gradio | CVE-2024-1561 (`component_server`) | CVE-2023-51449 (`/file=` traversal) |
|---|---|---|---|
| 9411 | 4.10.0 (vulhub's image) | yes | yes |
| 9412 | 4.12.0 (vulhub's image) | yes | |
| 9413 | 4.13.0 (built from `app/`) | | |

`app/` pins `huggingface_hub` below 0.26: later releases drop `HfFolder`,
which Gradio 4 imports.

```sh
docker compose -f test/labs/gradio/compose.yaml up -d --build
python3 test/labs/gradio/validate.py
docker compose -f test/labs/gradio/compose.yaml down
```

The check reads `/config` (the version and the components), then, where
the version doesn't rule it out: has `component_server` run
`move_resource_to_block_cache` on `/etc/passwd` and reads the copy through
`/file=`; and uploads a small file holding a random marker, then asks
`/file=<its directory>/../…/etc/passwd`. Both write only into Gradio's
temporary cache.
