# GitLab CI Lint lab

GitLab CE from the official images, trimmed to run side by side (one Puma
process, five Sidekiq threads, no Prometheus; each still wants about
3 GB), with a self-hosted interactsh-server answering the lab's DNS
(`*.oast.example.com`) for `--oob`, for `apps.gitlab-ci-lint`
(CVE-2021-39935).

| Port | Service | Expected |
|---|---|---|
| 10920 | interactsh-server (token `lab-only-oob-token`) | |
| 10921 | GitLab 13.10.2 | `app.gitlab.cve-2021-39935`: firm, certain with `--oob` |
| 10922 | GitLab 14.3.6 | nothing |

```sh
docker compose -f test/labs/gitlab-ci-lint/compose.yaml up -d
python3 test/labs/gitlab-ci-lint/validate.py
docker compose -f test/labs/gitlab-ci-lint/compose.yaml down
```

From 10.5 up to 14.3.6 (and 14.4.4, 14.5.2), `/api/v4/ci/lint` answers
anyone, and a configuration's `include: remote:` makes GitLab fetch the
URL. The check posts a one-job configuration without credentials: 13.10.2
lints it (`"status":"valid"`), 14.3.6 answers 401 (firm). With `--oob`, it
lints one that includes a file from the out-of-band host (certain).
GitLab refuses private addresses for the fetch by default ("Allow
requests to the local network" off), as the lab's interactsh-server's
is, but resolves the name first, and the lookup is the proof.
