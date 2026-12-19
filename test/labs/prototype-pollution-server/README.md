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

The same app with another library's merge (`MERGE`), each at its CVE's
release and the fix, Express 4.21 with cors:

| Ports | Library | Merge | Expected |
|---|---|---|---|
| 9654, 9655 | deep-extend 0.5.0 (CVE-2018-3750), 0.5.1 | `deepExtend(profile, body)` | found, nothing |
| 9656, 9657 | hoek 4.2.0 (CVE-2018-3728), 4.2.1 | `Hoek.merge(profile, body)` | found, nothing |
| 9660, 9661 | merge 1.2.0 (CVE-2018-16469), 1.2.1 | `merge.recursive(profile, body)` | found, nothing |
| 9662, 9663 | extend 3.0.1 (CVE-2018-16492), 3.0.2 | `extend(true, profile, body)` | found, nothing |
| 9664, 9665 | merge-deep 3.0.0 (CVE-2018-3722), 3.0.1 | `mergeDeep(profile, body)` | found, and not undone (below); nothing |
| 9666, 9667 | assign-deep 0.4.6 (CVE-2018-3720), 0.4.7 | `assignDeep(profile, body)` | found, nothing |
| 9668, 9669 | just-extend 3.0.0 (CVE-2018-16489), 4.0.2 | `extend(true, profile, body)` | found, nothing |
| 9670, 9671 | node.extend 2.0.0 (CVE-2018-16491), 2.0.1 | `extend(true, profile, body)` | found, nothing |
| 9672, 9673 | defaults-deep 0.2.3 (CVE-2018-3723), 0.2.4 | `defaultsDeep(profile, body)` | found, and not undone (below); nothing |
| 9674, 9675 | merge-options 1.0.0 (CVE-2018-3752), 1.0.1 | `mergeOptions(profile, body)` | found, nothing |
| 9676, 9677 | lodash.merge 4.6.0 (CVE-2018-16487), 4.6.2 | `merge(profile, body)` | found, nothing |
| 9678, 9679 | lodash.mergewith 4.6.0 (CVE-2018-16487), 4.6.2 | `mergeWith(profile, body, customizer)` | found, nothing |
| 9680, 9681 | lodash.defaultsdeep 4.6.0 (CVE-2019-10744), 4.6.1 | `defaultsDeep(profile, body)` | found, and not undone; nothing |
| 9682, 9683 | deap 1.0.0 (CVE-2018-3749), 1.0.1 | `deap(profile, body)` (extend) | found, nothing |
| 9684, 9685 | extend2 1.0.0 (CVE-2021-23568), 1.0.1 | `extend(true, profile, body)` | found, nothing |
| 9686, 9687 | deeply 2.0.3 (CVE-2019-10750), 3.1.0 | `deeply(profile, body)` | found, nothing |
| 9688, 9689 | nested-object-assign 1.0.3 (CVE-2021-23329), 1.0.4 | `nestedObjectAssign(profile, body)` | found, nothing |

The standalone lodash packages carry the lodash CVEs of their functions;
lodash.defaultsdeep 4.6.0 is polluted through `__proto__` (CVE-2019-10744
was reported through `constructor.prototype`, which the check doesn't send).

just-extend's advisories name 4.0.0 as the fix, but 4.0.0 is still
polluted by a JSON body's `__proto__`; 4.0.2 isn't, and is the fixed side
here.

merge-deep skips null values, and defaults-deep and lodash.defaultsdeep
set only what isn't set yet, so the scan's undoing (`exposedHeaders` null) doesn't reach
`Object.prototype`: the scan notes that the site still
shows the pollution and should be restarted, and `validate.py` expects
that note (restart the lab before running it again). mixin-deep 1.3.1
(CVE-2019-10746, through `constructor.prototype`) was tried: installed
today, it copies nothing at all (its dependencies resolve to releases it
can't call), so it isn't here.

```sh
docker compose -f test/labs/prototype-pollution-server/compose.yaml up -d --build
python3 test/labs/prototype-pollution-server/validate.py "$(which yawast)"
docker compose -f test/labs/prototype-pollution-server/compose.yaml down
```

`validate.py` scans them all at once, and checks each is put back after
(no header named, JSON on one line), merge-deep excepted.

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
