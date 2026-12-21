# DataEase lab

DataEase for `apps.dataease`: two ways past its token filter, without
credentials.

- CVE-2024-56511 (to 2.10.3): the filter matches its allow list against
  the raw URI, so `/geo/../<context>/de2api/...` passes as a `/geo/`
  request.
- CVE-2025-49001 (to 2.10.10): a token whose signature fails is answered
  401 but still let through to the controller.

And, through that token, CVE-2025-32966 (to 2.10.7): the datasource check
connects to the H2 URL it's given, INIT and all.

| Port | DataEase | Expected |
|---|---|---|
| 10151 | 2.10.3 (vulhub's image; under `/dataease`) | `app.dataease.cve-2024-56511` (certain), `app.dataease.cve-2025-49001` (firm), `app.dataease.cve-2025-32966` (certain) |
| 10152 | 2.10.7 (vulhub's image) | `app.dataease.cve-2025-49001` (firm), `app.dataease.cve-2025-32966` (certain) |
| 10824 | 2.10.8 (`fixed/` at v2.10.8) | `app.dataease.cve-2025-49001` (firm) |
| 10153 | 2.10.11 (fixed: vulhub's recipe on the official image, `fixed/`) | nothing |

One MySQL holds a database per server (`init.sql`); the servers restart
until it's ready.

```sh
docker compose -f test/labs/dataease/compose.yaml up -d --build
python3 test/labs/dataease/validate.py
docker compose -f test/labs/dataease/compose.yaml down
```

Both probes are GETs: the datasource types list, and
`/de2api/user/info` with a token signed by a random secret. The second
can't show the controller's answer (the filter has already begun its
401), only its error after it, so it is firm.

## Generic checks

`http.forbidden-bypass` doesn't find CVE-2024-56511: on 2.10.3 the API
answers 500 without a token (not a refusal), and the way past the filter
is through `/geo/`, a directory nothing on the site links to and no common
one. The dedicated check is the one that finds it.

**CVE-2025-32966.** With the forged token, the check posts
`/de2api/datasource/validate` an in-memory H2 URL whose `INIT` selects
from a table named `YW<random>`: H2's "Table … not found" naming it
means the INIT SQL ran (H2's `CREATE ALIAS` runs Java). The check only
connects; nothing is saved. The URL goes in both `jdbc` (read from 2.10.4
on) and `jdbcUrl` with `urlType` (read before that). 2.10.8 refuses it
("Has illegal parameter"). If the lab's MySQL was created before
`dataease2108` was added to `init.sql`, create it by hand or bring the lab
down with `-v` first.
