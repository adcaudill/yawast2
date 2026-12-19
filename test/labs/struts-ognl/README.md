# Struts OGNL lab

Apache Struts 2 apps that evaluate what is sent as OGNL (or deserialize
it), to validate the generic checks against real releases, all found
certain:

| Port | App | Expected |
|---|---|---|
| 10261 | S2-001 (CVE-2007-4556): a login form redisplayed after failed validation evaluates its values (vulhub's build, `s2-001/`) | `inject.el` on `username` and `password` |
| 10263 | S2-007 (CVE-2012-0838): a type conversion error evaluates the value in a quoted string (`s2-007/`) | `inject.el` on `age`, with `' + (a*b) + '` |
| 10264 | S2-012 (CVE-2013-1965): a redirect result evaluates the value into its URL (`s2-012/`) | `inject.el` on `name`, the product in the Location |
| 10265 | S2-013 (CVE-2013-1966): links that include the query evaluate it (`s2-013/`, `link.action?a=1`) | `inject.ssti` on `a` |
| 10266 | S2-048 (CVE-2017-9791): the Struts 1 plugin's message evaluates the name (vulhub's 2.3.32 showcase, `integration/editGangster.action`) | `inject.ssti` on `name` |
| 10262 | S2-053 (CVE-2017-12611): a Freemarker tag built from the value (vulhub's image, `hello.action`) | `inject.el` on `redirectUri` |
| 10268 | S2-059 (CVE-2019-0230): a tag's `id` evaluated again (vulhub's 2.5.16, `?id=1`) | `inject.el` on `id` |
| 10267 | S2-052 (CVE-2017-9805): the REST plugin's XStream (vulhub's 2.5.12 REST showcase, `orders/3/edit`) | `inject.deserialization`, XStream |

Forms are posted at `--level intrusive`. The proofs are products `a*b`
computes, shown in the page or the redirect, and for S2-052 a class name
XStream looked up (given the order's own XML with `--data`, as the API
serves it at `orders/3.xml`).

What the checks gained for these: `' + (a*b) + '` (S2-007), the redirect's
Location read (S2-012), and forms filled as a person would, an empty
`age` with a number (S2-048: an empty one is only the form's validation).
vulhub's environments have no fixed counterparts; `test/labs/struts` has
fixed Struts releases for the dedicated `apps.struts` probes.

```sh
docker compose -f test/labs/struts-ognl/compose.yaml up -d --build
python3 test/labs/struts-ognl/validate.py
docker compose -f test/labs/struts-ognl/compose.yaml down
```
