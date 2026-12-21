# ManageEngine ServiceDesk Plus lab

ServiceDesk Plus builds 11305 and 11306, built from ManageEngine's public
archive (archives.manageengine.com), for `apps.manageengine-sdp`.

| Port | ServiceDesk Plus | Expected |
|---|---|---|
| 11000 | build 11305 | `app.manageengine-sdp.cve-2021-44077` (firm) |
| 11001 | build 11306 | nothing |

```sh
docker compose -f test/labs/manageengine-sdp/compose.yaml up -d --build   # several minutes: each install is about 800 MB
python3 test/labs/manageengine-sdp/validate.py
docker compose -f test/labs/manageengine-sdp/compose.yaml down
```

**The image.** The Dockerfile downloads the 64-bit Linux installer and
runs it with `-i silent`. Three fixes were needed to make it start:
1. The silent install leaves every jar packed (`*.pack.gz`), and the
   server can't find its classes until they're unpacked. The image
   unpacks them with the bundled Java 8's `unpack200`, as the interactive
   installer does.
2. The bundled PostgreSQL won't run as root, so the server runs as an
   ordinary user.
3. PostgreSQL's data directory must be `0700`.

**The check.** ServiceDesk Plus stamps its build on its login page's
styles and scripts (`/style/select2.css?11305`). Each CVE is reported
from that build, because each proof uploads a file or runs code:
- CVE-2021-44077: before 11306.
- CVE-2021-37415: before 11302.
- CVE-2019-8394: before 10.0 build 10012.

The build matches what the server actually has. On 11305,
`/RestAPI/ImportTechnicians` exists and its security filter answers 401
("sdp.vulnerability.exceptionerror"); on 11306 it's gone (404).
