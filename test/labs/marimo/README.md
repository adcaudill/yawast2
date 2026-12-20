# marimo lab

marimo from PyPI, editing an empty notebook with its token authentication
on (the token here is `lab-only-token`), built from `app/`, for
`apps.marimo` (CVE-2026-39987).

| Port | marimo | Expected |
|---|---|---|
| 10908 | 0.22.5 | `app.marimo.cve-2026-39987` |
| 10909 | 0.23.0 | nothing |

```sh
docker compose -f test/labs/marimo/compose.yaml up -d --build
python3 test/labs/marimo/validate.py
docker compose -f test/labs/marimo/compose.yaml down
```

Before 0.23.0, marimo's other WebSocket endpoints check the token, but
`/terminal/ws` only checks the mode it runs in and the platform, and
opens a shell (a PTY) for whoever connects. The check, where marimo's
login page answers, opens it without the token and listens: 0.22.5
accepts it and the shell writes to it (here a locale warning, then the
prompt); nothing is typed, and closing the connection ends the shell.
0.23.0 refuses the upgrade with 403.
