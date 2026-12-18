# Spring Cloud Gateway lab

For `apps.spring-cloud-gateway` (CVE-2022-22947): routes added through the
gateway actuator evaluate SpEL with full access to Java.

| Port | Gateway | Expected (at `--level dangerous`) |
|---|---|---|
| 9701 | 3.1.0 (vulhub's image) | `app.spring-cloud-gateway.cve-2022-22947` |
| 9702 | 3.1.1 (vulhub's demo rebuilt, `app/`) | nothing: the route never loads |

`app/` is vulhub's demo (MIT) with the gateway version as a build
argument and its one route pointed at 127.0.0.1:1 rather than example.com.

```sh
docker compose -f test/labs/spring-cloud-gateway/compose.yaml up -d --build
python3 test/labs/spring-cloud-gateway/validate.py
docker compose -f test/labs/spring-cloud-gateway/compose.yaml down
```

Below `--level dangerous` the check only notes the actuator. At it, the
check adds a route matching only a random path, with an
`AddResponseHeader` value of `#{T(java.lang.Math).multiplyExact(a,b)}`,
refreshes, reads the route back (the product means SpEL ran), deletes the
route, and refreshes again. `validate.py` confirms that only the `index`
route is left.
