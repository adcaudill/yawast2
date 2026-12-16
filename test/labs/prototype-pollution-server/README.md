# Server-side prototype pollution lab

For `inject.prototype-pollution-server` at `--level dangerous`: a small
Express API (`app.js`) that deep-merges a JSON body into a stored profile
with lodash's `merge`, in the release with CVE-2018-3721 (`merge` follows
`__proto__`, so the body reaches `Object.prototype`) and the one that fixed
it. An OpenAPI document at `/openapi.json` describes the endpoints, so the
scan finds the JSON body to send.

| Port | lodash | Express | cors | Expected |
|---|---|---|---|---|
| 9651 | 4.17.4 | 4.21.2 | yes | found: the cors middleware names the made-up header in `Access-Control-Expose-Headers` |
| 9652 | 4.17.21 (fixed) | 4.21.2 | yes | nothing |
| 9653 | 4.17.4 | 4.17.3 | no | found: the JSON comes back indented by seven spaces |

```sh
docker compose -f test/labs/prototype-pollution-server/compose.yaml up -d --build
python3 test/labs/prototype-pollution-server/validate.py "$(which yawast)"
docker compose -f test/labs/prototype-pollution-server/compose.yaml down
```

`validate.py` scans the three at once, and checks each is put back after
(no header named, JSON on one line).

## What it showed

- **`json spaces` alone isn't enough.** PortSwigger's research used it,
  but Express 4.18 and later stop looking up settings at
  `Object.prototype` (`app.get` walks the chain only up to it): tried on
  Express 4.17.3, 4.18.2, 4.19.2, 4.20.0, 4.21.2, and 5.1.0, only 4.17.3
  indented. The cors middleware's `exposedHeaders`, which it reads from its
  options object on every request, showed the pollution on all six; the
  check sends both.
- **Putting it back:** `exposedHeaders: null` makes cors add no header, and
  `"json spaces": 0` indents nothing; the properties stay on
  `Object.prototype` (null and 0) until the application restarts.
