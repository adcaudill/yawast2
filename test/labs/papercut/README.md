# PaperCut MF lab

PaperCut MF on its trial, for `apps.papercut`. The images are a
community build of PaperCut's installer (`tomcat2111/papercut-mf`).
PaperCut doesn't publish images, and its old installers are gone from
its site.

| Port | PaperCut MF | Expected |
|---|---|---|
| 10970 | 22.0.8 (build 65190) | `app.papercut.cve-2023-27350` (certain), `app.papercut.cve-2023-27351`, `app.papercut.cve-2026-81578`, `app.papercut.cve-2026-82078` (firm) |
| 10971 | 22.1.1 (build 66714) | `app.papercut.cve-2026-81578`, `app.papercut.cve-2026-82078` |

```sh
docker compose -f test/labs/papercut/compose.yaml up -d
python3 test/labs/papercut/validate.py   # runs setup.py first
docker compose -f test/labs/papercut/compose.yaml down
```

A fresh server shows the configuration wizard on every page, and a
server in that state can be taken over anyway. `setup.py` walks the
wizard:
- the admin password is `lab-only-password`;
- a radio group with nothing selected gets its first option;
- every other field keeps the value offered.

The posts need `Origin` and `Referer`, or PaperCut answers 403.

**CVE-2023-27350.** Once the server is set up, 22.0.8 still serves
`/app?service=page/SetupCompleted` without a session: "Setup Complete",
with a Login button that signs whoever presses it in as the
administrator. 22.1.1 redirects to sign in. The check first confirms that
`/app` is the login page, not the wizard, and never presses Login.
CVE-2023-27351 was fixed in the same releases (20.1.7, 21.2.11, 22.0.9),
so it's reported with it.

**CVE-2026-81578 and CVE-2026-82078** come from the build number on the
login page's stylesheets (`style.css?65190papercut-mf`). Builds rise over
time across every line. A build at or below 23.0.9's (69402) predates
24.0, and so the fixes in 24.1.10, 25.0.13 and 26.0.5. Newer builds
aren't told apart. Both releases here are affected, and no fixed release
has an image.

CVE-2023-2533 (CSRF) needs a signed-in administrator's browser and isn't
checked.
