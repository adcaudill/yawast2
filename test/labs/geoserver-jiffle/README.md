# GeoServer Jiffle lab

GeoServer with its WPS extension, for `apps.geoserver-jiffle`
(CVE-2022-24816; in GeoServer, also CVE-2023-35042).

| Port | GeoServer | Expected |
|---|---|---|
| 10892 | 2.17.2 (vulhub's image) | `app.geoserver.cve-2022-24816` |
| 10893 | 2.20.4 (built from `app/` as vulhub builds 2.17.2, on Java 11) | nothing |

```sh
docker compose -f test/labs/geoserver-jiffle/compose.yaml up -d --build
python3 test/labs/geoserver-jiffle/validate.py
docker compose -f test/labs/geoserver-jiffle/compose.yaml down
```

JAI-EXT 1.1.21 and earlier compiles a Jiffle script into Java with the
script inside a comment, so `// */` closes it and what follows is Java.
The check's script declares a class whose static block throws an
exception holding a random marker and a product (`a*b`) the server
computes; the WPS error shows it. Nothing else runs. 2.20.4 (JAI-EXT
1.1.22) runs the script as Jiffle and answers with the image. The request
goes to `/geoserver/wms`, as GeoServer dispatches by the body; the check
first asks WPS to describe `ras:Jiffle` and does nothing where it isn't
offered. vulhub's 2.22.1 image has no WPS, so it can't stand for the fixed
release.
