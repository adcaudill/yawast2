# OFBiz StatsSinceStart lab

Apache OFBiz for `apps.ofbiz-ssrf` (CVE-2024-45507): StatsSinceStart,
reached past the login through `forgotPassword`, loads its screen
definition from the URL in `statsDecoratorLocation`; and for
`apps.ofbiz-datafile` (CVE-2024-45195): viewdatafile, reached the same
way, saves a file read from a URL wherever it's told.

| Port | Service | Expected (with `--oob`) |
|---|---|---|
| 10130 | interactsh-server (`*.oast.example.com`, token `lab-only-oob-token`) | |
| 10131 | OFBiz 18.12.15 (vulhub's image) | `app.ofbiz.cve-2024-45507`, certain; `app.ofbiz.cve-2024-45195`, firm (with or without `--oob`) |
| 10132 | OFBiz 18.12.16 (fixed: vulhub's recipe, `fixed/`) | nothing |

OFBiz is HTTPS on 8443. The OFBiz servers use the interactsh-server for
DNS. The out-of-band domain needs a real top-level domain: OFBiz's
parameter handling drops a URL on one it doesn't know (such as `.lab`),
and nothing is fetched. Without `--oob` the check doesn't run.

```sh
docker compose -f test/labs/ofbiz-ssrf/compose.yaml up -d --build
python3 test/labs/ofbiz-ssrf/validate.py
docker compose -f test/labs/ofbiz-ssrf/compose.yaml down
```

The out-of-band server answers with nothing OFBiz can render as a
screen, so nothing runs.

**CVE-2024-45195.** `apps.ofbiz-datafile` asks
`/webtools/control/forgotPassword/viewdatafile` with no parameters:
18.12.15 renders the Work With Data Files screen (its form held back by
the screen's own permission check; the view's action, which saves the
file, runs before it), where `/webtools/control/viewdatafile` is the login
page. 18.12.16 answers "An active login is required for view with name
[viewdatafile]". Nothing is read or written: the view does that only with
a file and a definition named.
