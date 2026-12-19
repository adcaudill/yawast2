# GeoServer SSRF lab

GeoServer for the generic `inject.ssrf` (CVE-2021-40822): the demo
requests' `TestWfsPost` fetches the `url` it's given, and before 2.19.3
(2.18.5, 2.17.6) it checked only that the URL's host was the request's,
not its port or path.

| Port | GeoServer | Expected |
|---|---|---|
| 10361 | 2.19.1 (vulhub's image) | `inject.ssrf` (certain) on `url` |
| 10362 | 2.22.1 (vulhub's image; fixed since 2.19.3) | nothing |

```sh
docker compose -f test/labs/geoserver-ssrf/compose.yaml up -d
python3 test/labs/geoserver-ssrf/validate.py
docker compose -f test/labs/geoserver-ssrf/compose.yaml down
```

The scan starts at the root (a 404: GeoServer is under `/geoserver/`).
`discovery.product-endpoints` recognizes GeoServer by its probe and gives
`TestWfsPost`'s form, with `url` naming the site's own address (`{origin}`
in the catalog). At `--level intrusive` (the form is a POST),
`inject.ssrf` asks for the target's pages through the loopback address and
common internal ports: 2.19.1 fetches its own page from `127.0.0.1:8080`
and shows it; 2.22.1 refuses anything outside its own `/geoserver`.
