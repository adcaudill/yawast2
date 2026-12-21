# ImageMagick lab

ImageMagick behind vulhub's upload page (MIT; `index.php` resizes each
upload with `convert` and links the copy), built from `app/` (vulhub's
recipe on Debian 12, without Ghostscript), for `http.upload`.

| Port | ImageMagick | Expected |
|---|---|---|
| 10850 | 7.1.0-49 | `http.upload.image-file-read` (CVE-2022-44268) |
| 10851 | 7.1.1-0 | nothing |

```sh
docker compose -f test/labs/imagemagick/compose.yaml up -d --build   # ImageMagick compiles: several minutes, emulated
python3 test/labs/imagemagick/validate.py
docker compose -f test/labs/imagemagick/compose.yaml down
```

The check (at `--level intrusive`) uploads a 1x1 PNG whose `tEXt` chunk
is `profile` = `/etc/passwd`. ImageMagick reads the named file as the
image's profile and writes it, as hex, into a zTXt chunk ("Raw profile
type") of the PNG it makes. The check fetches the new images the answer
links, inflates their text chunks, and looks for `root:x:0:0:` in hex. It
runs whether or not the upload's original is served back, which a
resizing site never does.

7.1.0-51 still leaked in this lab; the flaw was disclosed in February
2023, so the fixed side is 7.1.1-0.
