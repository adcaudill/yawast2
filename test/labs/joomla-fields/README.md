# Joomla com_fields lab

Joomla 3.7 for `apps.joomla-fields` (CVE-2017-8917): com_fields puts
`list[fullordering]` into its SQL unescaped.

| Port | Joomla | Expected |
|---|---|---|
| 10021 | 3.7.0 (vulhub's image) | `app.joomla.cve-2017-8917` |
| 10022 | 3.7.1 (vulhub's image with 3.7.1 swapped in; `fixed/`) | nothing |

Each installs itself on first start into its own database on one MySQL
5.7.

```sh
docker compose -f test/labs/joomla-fields/compose.yaml up -d --build
python3 test/labs/joomla-fields/validate.py
docker compose -f test/labs/joomla-fields/compose.yaml down
```

The check orders by `updatexml(0x23,concat(0x7e,(select a*b)),1)`: the
product comes back in MySQL's XPath error. A read-only expression.

The generic `inject.sqli` finds it too (certain), started at com_fields'
ordering URL (`index.php?option=com_fields&view=fields&layout=modal&list[fullordering]=a.title`):
a quote breaks the ORDER BY, and MySQL computes a marker (hex literals:
Joomla escapes quotes) and a product into its XPATH error. `validate.py`
runs both.
