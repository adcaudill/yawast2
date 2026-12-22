# UniFi OS Server lab

Ubiquiti's UniFi OS Server, from Ubiquiti's own installers, for
`apps.unifi-os`: CVE-2026-34908 and CVE-2026-34909 (a path that goes around
the sign-in) and CVE-2026-34910 (commands run from the package update page),
all three exploited.

| Port | Release | |
|---|---|---|
| 11070 (HTTPS) | 5.0.6 | affected |
| 11071 (HTTPS) | 5.0.8 | fixed: the path is refused (400) |

```sh
python3 test/labs/unifi-os/load.py            # 1.7 GB of downloads, once
docker compose -f test/labs/unifi-os/compose.yaml up -d
python3 test/labs/unifi-os/validate.py
docker compose -f test/labs/unifi-os/compose.yaml down
```

Each takes about 1.3 GB of memory. arm64 only as written; `load.py` says
where the other installers are (`FIRMWARE_PLATFORM` names the platform).

The server is a whole Debian under systemd. It gets a control group of its
own to write to, and three capabilities, not `--privileged`. It has no DNS,
as it calls Ubiquiti when it starts, and sets its clock's zone from where it
is. Its UUID has to be a version 5 one: the Network application stops at any
other, and the setup waits for that application.

Until it's set up, a console asks nobody to sign in, and `apps.unifi-os`
reports nothing: `validate.py` sets both up, with an account of the lab's.

The general checks (`http.forbidden-bypass`, `http.static-traversal`,
`inject.cmdi`) find none of this from the front page: nothing there links to
the update page.
