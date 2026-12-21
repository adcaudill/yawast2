# Gradio lab

vulhub's one-interface Gradio app for `apps.gradio-files`, and an app
with a file input (`app-upload/`).

| Port | Gradio | CVE-2024-1561 (`component_server`) | CVE-2023-51449 (`/file=` traversal) |
|---|---|---|---|
| 9411 | 4.10.0 (vulhub's image) | yes | yes |
| 9412 | 4.12.0 (vulhub's image) | yes | |
| 9413 | 4.13.0 (built from `app/`) | | |

| Port | Gradio (built from `app-upload/`) | CVE-2024-1728 (a file input takes any path) |
|---|---|---|
| 9414 | 4.19.1 | yes |
| 9415 | 4.19.2 | |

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

`app-upload/` is an `UploadButton` feeding a `File` output. Before
4.19.2 a file input takes any path of the server's as its "upload" and
copies the file into the cache (CVE-2024-1728). The check finds the
app's first event whose input is a file component (`/config`'s
dependencies), sends `/etc/passwd` as that input through `/queue/join`,
reads the output from `/queue/data` (the stream closes once the event
completes), and reads the copy through `/file=`. The app's function runs
once with it. The text-only apps have no file input, so they don't
report it.
