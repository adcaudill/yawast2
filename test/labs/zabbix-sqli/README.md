# Zabbix SQL injection lab

Zabbix's web front end on vulhub's database, to validate the generic
`inject.sqli` against CVE-2016-10134: `jsrpc.php`'s `profileIdx2`,
without a login, reaches an INSERT unquoted.

| Port | Zabbix | Expected |
|---|---|---|
| 10241 | 3.0.3 (vulhub's image) | `inject.sqli` on `profileIdx2`, certain |
| 10242 | 3.0.4 (fixed, the official image) | nothing |

The scans start at the RPC URL with its parameters
(`jsrpc.php?type=0&mode=1&method=screen.get&profileIdx=web.item.graph&resourcetype=17&profileIdx2=1`).
A number in an INSERT errs on `1'` and on the balanced `1''` alike, so
the quote alone is firm; MySQL computing a marker and product into its
XPATH error (`AND updatexml(...)`) makes it certain. 3.0.4 shows SQL
errors too ("Incorrect integer value", quoting the value), and isn't
reported. No Zabbix server runs: the front end doesn't need it for this.

```sh
docker compose -f test/labs/zabbix-sqli/compose.yaml up -d
python3 test/labs/zabbix-sqli/validate.py
docker compose -f test/labs/zabbix-sqli/compose.yaml down
```

The INSERTs write the guest's profile settings; with the injected
expression they fail.
