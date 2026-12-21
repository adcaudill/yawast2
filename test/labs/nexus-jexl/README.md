# Nexus JEXL lab

Nexus Repository Manager 3 from the official images, for
`apps.nexus-jexl`. `setup.sh` stores one component in `maven-releases` (as
admin, admin123 as these releases ship): the preview needs assets.

| Port | Nexus | Expected |
|---|---|---|
| 10860 | 3.14.0 | `app.nexus.cve-2019-7238` |
| 10861 | 3.15.0 | nothing ("User is not permitted: nexus:selectors:*") |

```sh
docker compose -f test/labs/nexus-jexl/compose.yaml up -d   # emulated on Apple silicon: several minutes
python3 test/labs/nexus-jexl/validate.py
docker compose -f test/labs/nexus-jexl/compose.yaml down
```

The content selector preview (`coreui_Component.previewAssets` over
`/service/extdirect`) needs no permission in 3.14.0 and evaluates a JEXL
expression against every asset. The check asks it for the assets where
`233.class.forName('java.lang.Thread') != null` holds, then where `== null`
does: assets for the first and none for the second mean the expression
ran, with Java's classes reachable. A timed `sleep` would run once per
asset (54 seconds for 3 here), so the check uses the expression's truth
instead. With no assets stored the check only notes that it can't tell.
