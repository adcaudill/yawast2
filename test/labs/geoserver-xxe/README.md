# GeoServer XXE lab

GeoServer from OSGeo's images with its demo data (`topp:states`), for the
generic `inject.xxe` through the product endpoint catalog
(CVE-2025-58360).

| Port | GeoServer | Expected (at `--level intrusive`) |
|---|---|---|
| 10874 | 2.25.2 | `inject.xxe` (CVE-2025-58360) |
| 10875 | 2.25.6 | nothing |

```sh
docker compose -f test/labs/geoserver-xxe/compose.yaml up -d
python3 test/labs/geoserver-xxe/validate.py
docker compose -f test/labs/geoserver-xxe/compose.yaml down
```

Before 2.25.6 (and 2.26.2), a WMS GetMap request whose parameters are in
the query and whose body is a bare StyledLayerDescriptor resolves the
SLD's external entities. The catalog's GeoServer entry now recognizes the
server by its WMS capabilities (2.25's web page has no title to match)
and lists that request, so `inject.xxe` sends its entities in the SLD
body. The scan starts at the root.
