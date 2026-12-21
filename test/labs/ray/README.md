# Ray lab

A Ray head node with its dashboard (port 8265, no authentication, as Ray
ships), from the official images, for three CVEs of the same releases.

| Port | Ray | Expected |
|---|---|---|
| 10734 | 2.6.3 | `inject.cmdi` on `/worker/cpu_profile`'s `format` (CVE-2023-6019), `http.static-traversal` through `/static/` (CVE-2023-6020), `app.ray.cve-2023-6021`, `app.ray.cve-2023-48022` |
| 10735 | 2.8.1 | `app.ray.cve-2023-48022` only |

```sh
docker compose -f test/labs/ray/compose.yaml up -d   # 2.6.3 runs emulated (amd64 only) on Apple silicon
python3 test/labs/ray/validate.py
docker compose -f test/labs/ray/compose.yaml down
```

- **CVE-2023-6019, generic.** The CPU profiler builds a `py-spy` command
  line with the `format` parameter and runs it through a shell. Nothing
  links to it (the dashboard is a React application), so the product
  endpoints catalog (`internal/endpoints/endpoints.yaml`) names it for a
  page titled "Ray Dashboard". `inject.cmdi` finds it from its output (the
  `$(...)` result ends up in the error naming the profile file). 2.8.0
  already checks the format against the three it allows, so the lab's
  vulnerable side is 2.6.3, the release the public report used.
- **CVE-2023-6020, generic.** The dashboard serves `/static` with
  aiohttp's `follow_symlinks=True`, which doesn't keep `../` inside it
  (aiohttp's CVE-2024-23334); `http.static-traversal` climbs out from
  `/static/css/`.
- **CVE-2023-6021, `apps.ray`.** The log API (`/api/v0/logs/file`) reads a
  file by a name relative to the log directory, `../` allowed. It needs a
  node's address, which the check takes from `/nodes?view=summary`; a
  generic check can't supply that. The answer is a stream whose first
  line starts with a status byte (`1`), and `lines` counts from the end,
  so the check asks for 100.
- **CVE-2023-48022 ("ShadowRay"), `apps.ray`.** The Jobs API submits jobs
  (code run on the cluster) without authentication, on every release: Ray
  holds that the dashboard isn't meant to be reachable, and has no fix.
  The check lists `/api/jobs/` without credentials (a GET; nothing is
  submitted), so both releases report it.
