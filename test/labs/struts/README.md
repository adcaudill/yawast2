# Apache Struts 2 lab

Struts 2 from [vulhub](https://github.com/vulhub/vulhub)'s images, for
`apps.struts`.

| Port | Struts | Expected |
|---|---|---|
| 9841 | 2.3.30 | `app.struts.cve-2017-5638` (S2-045) |
| 9842 | the 2.3.34 showcase, with vulhub's `struts-actionchaining.xml`: `actionChain1`, an action without a namespace that redirects | `app.struts.cve-2018-11776` (S2-057) on `/actionChain1.action`; S2-045 is fixed (2.3.32) |
| 9843 | 2.5.25 | nothing |

```sh
docker compose -f test/labs/struts/compose.yaml up -d
python3 test/labs/struts/validate.py
docker compose -f test/labs/struts/compose.yaml down
```

Both probes compute a product with OGNL and look for it in the response:
S2-045's Content-Type adds a response header holding it; S2-057's
namespace (`/${a*b}/actionChain1.action`) puts it in the redirect.
Nothing else runs. Nothing on the showcase links `actionChain1.action`
(vulhub adds it), so the scan targets it, as a scan of an application
whose actions are known would.
