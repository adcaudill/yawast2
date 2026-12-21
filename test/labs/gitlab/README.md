# GitLab lab

GitLab CE from the official images, trimmed (one Puma process, no
Prometheus), for `apps.gitlab`.

| Port | GitLab | Expected |
|---|---|---|
| 10815 | 13.10.2 | `app.gitlab.cve-2021-22205` |
| 10816 | 13.10.3 | nothing |

```sh
docker compose -f test/labs/gitlab/compose.yaml up -d   # emulated on Apple silicon: ~5 minutes to start, ~3 GB each
python3 test/labs/gitlab/validate.py
docker compose -f test/labs/gitlab/compose.yaml down
```

Images uploaded to `/uploads/user`, without signing in (a CSRF token
from the sign-in page is enough), go to ExifTool, which reads a DjVu
image's annotation as a Perl string; a backslash before a newline ends
the string, and what follows runs (CVE-2021-22204). The check uploads,
as a `.jpg`, a one-pixel DjVu image (`djvumake`'s, its bytes in the
check) whose annotation runs `sleep(n)`: the answer delayed as asked,
against a `sleep(0)` control and the delay doubled
(`inject.ConfirmDelay`), is the finding. Nothing runs but `sleep`, and
the upload is refused (422) after the metadata is read. One `sleep(0)`
upload goes first, untimed: the first image a process handles loads
ExifTool, slow enough to spoil a control. 13.10.3 checks
the file's type first and answers at once.

Root's password is set in the compose file: a new instance otherwise
sends every page, the sign-in page included, to setting it (a page yawast
holds back as one that changes the site). The validator waits for an
answer below 500 (GitLab answers 502 while it starts) and scans one
instance at a time.
