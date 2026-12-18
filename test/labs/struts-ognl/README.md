# Struts OGNL forms lab

Apache Struts 2 forms that evaluate what is submitted as OGNL, to
validate the generic `inject.el` (in `inject.ssti`) against two real
releases:

| Port | App | Expected (`--level intrusive`) |
|---|---|---|
| 10261 | S2-001 (CVE-2007-4556): a login form redisplayed after failed validation evaluates its values as `%{...}` (vulhub's build, `s2-001/`) | `inject.el` on `username` and `password`, certain |
| 10262 | S2-053 (CVE-2017-12611): a Freemarker tag built from `redirectUri` (vulhub's image, `/hello.action`) | `inject.el` on `redirectUri`, certain |

Both are forms (POST), which the injection checks test at `--level
intrusive`; the proof is a product `%{a*b}` computes, shown in the page.
vulhub's environments have no fixed counterparts (S2-001's is a prebuilt
WAR); `test/labs/struts` has fixed Struts releases for the dedicated
`apps.struts` probes.

```sh
docker compose -f test/labs/struts-ognl/compose.yaml up -d --build
python3 test/labs/struts-ognl/validate.py
docker compose -f test/labs/struts-ognl/compose.yaml down
```
