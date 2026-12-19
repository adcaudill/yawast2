# Cacti SQL injection lab

Cacti with guest access on, to validate the generic `inject.sqli` against
CVE-2023-39361: `graph_view.php`'s `rfilter` (a regular expression for
graph titles) reaches SQL inside a double-quoted string, for the guest.

| Port | Cacti | Expected |
|---|---|---|
| 10251 | 1.2.24 (vulhub's image) | `inject.sqli` on `rfilter` (boolean-based, firm) |
| 10252 | 1.2.25 (fixed: vulhub's recipe, `build/`) | nothing |

The scans start at the tree view with a filter
(`graph_view.php?action=tree_content&node=1-1-tree_anchor&rfilter=Lab`).
Each Cacti has its own MySQL; `entrypoint.sh` (vulhub's, extended) loads
the schema, marks the install done, turns guest access on, and puts one
graph, "Lab traffic", on the Default Tree (`graph.sql`).

What the check needs here, and why it took changes to the comparer:

- **A graph on the tree.** Cacti shows no SQL errors (it logs them), and
  the condition only applies to the rows listed: on an empty tree, true
  and false answer alike, and `AND SLEEP()` never runs. A real Cacti has
  graphs.
- **Its echoes of the filter removed.** Cacti echoes the filter with
  `htmlspecialchars` (`&quot;`) and, in a script, with its quotes dropped.
- **Its noise ignored.** Unix times near now (`graph_start`), and a CSRF
  token only the empty result shows.

vulhub's own proof uses UNION, which the generic check doesn't send.
Bullseye's security mirror no longer serves what its index lists, so the
1.2.25 build goes without it.

```sh
docker compose -f test/labs/cacti-sqli/compose.yaml up -d --build
python3 test/labs/cacti-sqli/validate.py
docker compose -f test/labs/cacti-sqli/compose.yaml down
```
