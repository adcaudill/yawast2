# Apache Struts 2 lab

Struts 2 from [vulhub](https://github.com/vulhub/vulhub)'s images, for
`apps.struts`.

| Port | Struts | Expected |
|---|---|---|
| 9841 | 2.3.30 | `app.struts.cve-2017-5638` (S2-045) |
| 9842 | the 2.3.34 showcase, with vulhub's `struts-actionchaining.xml`: `actionChain1`, an action without a namespace that redirects | `app.struts.cve-2018-11776` (S2-057) on `/actionChain1.action`; S2-045 is fixed (2.3.32) |
| 9843 | 2.5.25 (vulhub's S2-061 app: `<s:a id="%{id}">`) | `app.struts.cve-2020-17530` (S2-061) |
| 9844 | 2.3.13's example (vulhub's S2-016 build, `s2-016/`) | `app.struts.cve-2013-2251` (S2-016, through `/index.action`) and S2-045 |
| 9845 | 2.5.26 (the S2-061 app built on the fix, `s2-061/`) | nothing |
| 9846 | 2.3.28 (vulhub's image, dynamic method invocation on) | `app.struts.cve-2016-3081` (S2-032, through `/index.action`) and S2-045 |

```sh
docker compose -f test/labs/struts/compose.yaml up -d --build
python3 test/labs/struts/validate.py
docker compose -f test/labs/struts/compose.yaml down
```

Each probe computes a product with OGNL and looks for it in the response:
S2-045's Content-Type adds a response header holding it; S2-057's
namespace (`/${a*b}/actionChain1.action`) and S2-016's
`?redirect:%{a*b}` put it in the redirect; S2-032's `method:` parameter adds a header holding it
(its strings from other parameters); S2-061's `?id=%{a*b}` puts it
in the tag's attribute.
Nothing else runs. Nothing on the showcase links `actionChain1.action`
(vulhub adds it), so the scan targets it, as a scan of an application
whose actions are known would.
