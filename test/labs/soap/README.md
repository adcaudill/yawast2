# SOAP

Real SOAP stacks, found by `discovery.wsdl` (or given with `--wsdl`).

| Port | Stack | |
|---|---|---|
| 8801 | PHP SoapServer, document/literal | `GetItem` (SQL injection), `GetItemSafe` |
| 8802 | Python spyne, document/literal wrapped | `lookup` (SQL injection), `lookup_safe` |
| 8803 | Apache CXF 4 (JAX-WS), `/catalog` | `getProduct`, `listOrders`; refuses a SOAPAction that doesn't match the body |

```sh
docker compose -f test/labs/soap/compose.yaml up -d --build
python3 test/labs/soap/probe.py path/to/yawast
docker compose -f test/labs/soap/compose.yaml down
```

`probe.py` scans each with WSDL discovery, the injection checks, and SOAP
action spoofing, and compares what's found with what's expected.

## Results

| Stack | Found |
|---|---|
| PHP SoapServer | `inject.sqli` (`GetItem/id`), `http.files.api-description`, `http.soap.action-spoofing` (the body's operation ran) |
| spyne | `inject.sqli` (`lookup/username`), `http.files.api-description`, `http.soap.action-spoofing` (the body's operation ran) |
| Apache CXF | nothing: a mismatched SOAPAction is a fault ("Unexpected wrapper element ... Expected ...") |

CXF's endpoint has no `.asmx` or `?wsdl` link to find it by, so `probe.py`
passes its WSDL with `--wsdl`.
