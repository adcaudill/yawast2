# Magento lab

Magento Open Source 2.4.7 from VulnCheck's image (Bitnami's Magento),
with MariaDB, Elasticsearch 7 and a self-hosted interactsh-server, for
`apps.magento`. No fixed release (2.4.7-p1 or later) has an image.

| Port | Magento | Expected |
|---|---|---|
| 10997 | 2.4.7 | `app.magento.cve-2024-34102` (certain, with `--oob`) |
| 10996 | interactsh-server (`*.oast.lab`) | |

```sh
docker compose -f test/labs/magento/compose.yaml up -d   # Magento installs itself: about 5 minutes
python3 test/labs/magento/validate.py
docker compose -f test/labs/magento/compose.yaml down -v
```

Bitnami's scripts take only Elasticsearch (5, 6 or 7) as the search
engine, not OpenSearch.

**CVE-2024-34102 (CosmicSting).** The check identifies Magento through
`/rest/V1/directory/currency`, asking for JSON. Sent with a browser's
`Accept` header, Magento answers that endpoint in XML. It then POSTs
`/rest/V1/guest-carts/<random>/estimate-shipping-methods` with an
`address` whose `totalsReader.collectorList.totalCollector.sourceData.data`
is XML naming an external DTD on the out-of-band host.

2.4.7 fetches the DTD (it answers 500), and that fetch is the finding.
The DTD is whatever the out-of-band host returns; nothing is read from
the server. Without `--oob` the check sends nothing, because the fetch is
the XML's only effect.

Not checked:
- CVE-2025-54236 (SessionReaper): its proof writes a session file.
- CVE-2026-48356 (PolyShell, an upload), CVE-2026-75650 (code in
  template processing) and CVE-2026-71362: their proofs upload a file,
  run code or store a script.
- CVE-2022-24086 (before 2.4.3-p1): no affected image.

Magento shows only its major and minor version (`/magento_version`), not
its patch level, so none of these can be gated on version either.
