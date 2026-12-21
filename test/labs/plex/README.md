# Plex Media Server lab

Plex Media Server from Plex's images (unclaimed), for `apps.plex`, with a
self-hosted interactsh-server for `--oob`.

| Port | Plex | Expected |
|---|---|---|
| 10966 | 1.43.2.10687 | `app.plex.cve-2026-96652` (firm; certain with `--oob`), `app.plex.cve-2026-96654`, `app.plex.cve-2026-96655`, `app.plex.cve-2026-96656` (firm) |
| 10967 | 1.43.3.10861 | nothing |
| 10965 | interactsh-server (`*.oast.lab`) | |

```sh
docker compose -f test/labs/plex/compose.yaml up -d
python3 test/labs/plex/validate.py
docker compose -f test/labs/plex/compose.yaml down
```

**CVE-2026-96652** (the Plex2Shell chain's SSRF). A client registers
with a held-open `GET /player/proxy/poll`. It sends any `X-Plex-Token`
and the `X-Plex-Client-Identifier`, `-Product`, `-Version`, `-Platform`,
`-Platform-Version`, `-Device`, `-Device-Name` and `-Model` headers;
without `-Model` the poll is refused with a 400. The client then sends
`GET /player/timeline/subscribe?…&protocol=<URL>&port=80&commandID=1`.
Both releases take `protocol=http` (200). Only 1.43.2 takes a URL; the
fix answers 400. That difference is the firm finding, made with a URL
under `.invalid`. With `--oob` the URL is on the out-of-band host, and
1.43.2 posts its timeline there (`POST http://<host>/yawast://<client>:80/:/timeline`).

Plex posts when the client goes away. An unsubscribe would send the
POST at once, but yawast's safety rules hold back any request named for
unsubscribing. So the POST comes when Plex drops the client, 30 seconds
after its last poll. `validate.py` gives the `--oob` scans 45 seconds.
The chain itself points `protocol` back at the server's own agent search
to send the owner's token away; the check never does.

**CVE-2026-96654, CVE-2026-96655 and CVE-2026-96656** come from the
`version` that `/identity` shows without authentication. Their proofs
send the owner's token away or write a file.

CVE-2020-5741 (Plex 1.19.3's camera upload) needs the owner's account
and isn't checked.
