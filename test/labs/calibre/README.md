# calibre lab

calibre's content server for `apps.calibre-export` (CVE-2024-6781): the
calibredb export command, which the server runs for anyone as it is
read-only, reads a book's "extra file" from a path joined to the book's
folder unchecked.

| Port | calibre | Expected |
|---|---|---|
| 10181 | 7.14.0 | `app.calibre.cve-2024-6781` |
| 10182 | 7.16.0 (fixed) | nothing (no such file) |

The fix is first in 7.16.0, though some trackers name 7.15.0, which
still reads the file. Each is calibre's release tarball (`app/`, for the
host's architecture) with a library of one empty book.

```sh
docker compose -f test/labs/calibre/compose.yaml up -d --build
python3 test/labs/calibre/validate.py
docker compose -f test/labs/calibre/compose.yaml down
```
