# GitLab (Files API) lab

GitLab CE, trimmed, for `apps.gitlab`'s CVE-2026-85706. Apart from
`test/labs/gitlab` (13.10, CVE-2021-22205) so the two pairs needn't run at
once.

| Port | GitLab | Expected |
|---|---|---|
| 10827 | 19.3.1 (vulhub's image) | `app.gitlab.cve-2026-85706` |
| 10828 | 19.3.2 (official image) | nothing (401) |

```sh
docker compose -f test/labs/gitlab-files/compose.yaml up -d   # emulated on Apple silicon: ~10 minutes, ~4 GB each
python3 test/labs/gitlab-files/validate.py
docker compose -f test/labs/gitlab-files/compose.yaml down
```

Workhorse strips the upload fields (`file.path`) from requests it hasn't
signed, but doesn't know the Files API's route written
`/repository/%66iles/`, which Rails decodes and serves; Rails opens the
`file.path` given before it looks up the project or the user. The check
posts, to a random project, `file.path=/etc/passwd` and then a random
path under `/etc`: "local file not present" for the missing one only is
the finding, with the plain `/repository/files/` route (where Workhorse
strips the field) answering both alike as the control. It reads no file
back: vulhub's PoC leaks `gitlab.yml` through the form parser's error,
which would put configuration in the report. 19.3.2 answers 401.
