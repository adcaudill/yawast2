# Jellyfin lab

Jellyfin from the official images (not set up: the endpoint needs no
account), for the generic `inject.ssrf` (CVE-2021-29490).

| Port | Jellyfin | Expected |
|---|---|---|
| 8096 | 10.7.2 | `inject.ssrf` on `/Images/Remote`'s `imageUrl` (certain) |
| 10761 | 10.7.3 | nothing (404) |

```sh
docker compose -f test/labs/jellyfin/compose.yaml up -d
python3 test/labs/jellyfin/validate.py
docker compose -f test/labs/jellyfin/compose.yaml down
```

`/Images/Remote` fetched the `imageUrl` it was given, for anyone, and
answered with what it got. Nothing links to it, so the product endpoints
catalog names it for a page titled Jellyfin. `inject.ssrf` gives it the
target's own pages (its address directly and through the loopback); the
answer holding the page is what only a fetch could show. The scan's
address must be one the server can fetch itself, as a public address is:
10.7.2 listens on 8096 inside and out. On a mapped port (`10760:8096`)
the fetch of `127.0.0.1:10760` fails inside the container, and with no
`--oob` nothing else shows it.
