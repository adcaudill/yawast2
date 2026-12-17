# GeoServer lab

For `apps.geoserver` (CVE-2024-36401): GeoServer (GeoTools) evaluates OGC
requests' property names as XPath with commons-jxpath, which calls Java.

| Port | GeoServer | Expected |
|---|---|---|
| 9941 | 2.23.2 (vulhub's image) | `app.geoserver.cve-2024-36401` |
| 9942 | 2.25.2 (the official image, with its demo data) | nothing ("No such attribute") |

```sh
docker compose -f test/labs/geoserver/compose.yaml up -d
python3 test/labs/geoserver/validate.py
docker compose -f test/labs/geoserver/compose.yaml down
```

The check reads WFS GetCapabilities for a feature type, then asks
GetPropertyValue for the property `java.util.Locale.getDefault()`: a
vulnerable server calls it, and fails casting the Locale, naming its class
("class java.util.Locale cannot be cast to class
org.opengis.feature.type.AttributeDescriptor"). Reading the default locale
changes nothing.
