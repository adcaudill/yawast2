# ColdFusion locale lab

Adobe ColdFusion 8.0.1 (vulhub's image) for the generic
`inject.path-traversal` (CVE-2010-2861): the administrator's `enter.cfm`
reads the file its `locale` names, cut at a null byte, before anyone
signs in.

| Port | ColdFusion | Expected |
|---|---|---|
| 10431 | 8.0.1 | `inject.path-traversal` (certain) on `locale` |

No fixed release has an image (the fix was a hotfix to 8.0.1 and 9.0.1).

```sh
docker compose -f test/labs/coldfusion-locale/compose.yaml up -d
python3 test/labs/coldfusion-locale/validate.py
docker compose -f test/labs/coldfusion-locale/compose.yaml down
```

The root is a directory listing that links to `/CFIDE/`;
`discovery.product-endpoints` recognizes ColdFusion and gives
`/CFIDE/administrator/enter.cfm?locale=en`. `locale` names a file
(translations), so `inject.path-traversal` tests it: the null-byte climb
(`../../../etc/passwd%00.png`) reads `/etc/passwd`.
