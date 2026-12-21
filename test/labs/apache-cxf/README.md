# Apache CXF lab

vulhub's CXF test service (MIT; `base/apache-cxf`: one SOAP operation
whose parameter is a bean, CXF's default JAXB binding), built from `app/`,
for the generic `inject.xxe`.

| Port | CXF | Expected |
|---|---|---|
| 10829 | 3.5.4 | `inject.xxe` (technique `xop-include`; CVE-2022-46364) |
| 10830 | 3.5.5 | nothing |

```sh
docker compose -f test/labs/apache-cxf/compose.yaml up -d --build
python3 test/labs/apache-cxf/validate.py
docker compose -f test/labs/apache-cxf/compose.yaml down
```

`discovery.wsdl` reads `/test?wsdl` and builds the operation's request.
CXF refuses a DOCTYPE in SOAP, so `inject.xxe`'s entities go nowhere, but
it also sends the request as an XOP package (MTOM, `multipart/related`)
whose element holds `<xop:Include href="file:///etc/passwd"/>`: CXF
before 3.5.5 fetches the href as the element's binary content and answers
it base64-encoded (in the result, or in the "Not a number" error for a
number field), which the check decodes. The SOAP operation is a POST, so
the validator scans at `--level intrusive`.

vulhub files this environment under CVE-2024-28752 (the Aegis binding's
variant, fixed in 3.5.8), but its service uses JAXB at 3.2.14, which is
CVE-2022-46364's flaw. Built with the Aegis binding at 3.5.7, the service
didn't fetch the include, so CVE-2024-28752 isn't claimed.
