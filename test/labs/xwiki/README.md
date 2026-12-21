# XWiki lab

XWiki for `apps.xwiki-groovy`: its search pages render the search text
in a heading as wiki syntax, so `}}}` lets it run its own macros, Groovy
among them, for anyone.

- CVE-2025-24893 (before 15.10.11, 16.4.1, 16.5.0): `Main.SolrSearch`
  with `media=rss`.
- CVE-2024-31982 (before 14.10.20, 15.5.4, 15.10-rc-1):
  `Main.DatabaseSearch`.

| Port | XWiki | Expected |
|---|---|---|
| 10164 | 15.5.2 | the two below, and `app.xwiki.cve-2024-21650` (at `--level intrusive`) |
| 10161 | 15.5.3 | `app.xwiki.cve-2025-24893`, `app.xwiki.cve-2024-31982` |
| 10162 | 15.10.10 | `app.xwiki.cve-2025-24893` |
| 10163 | 15.10.11 | nothing |

Each is XWiki's demo distribution (Jetty and HSQLDB, `app/`), which comes
with the standard flavor installed: the official images start without it,
and so without these pages, until the distribution wizard runs. The
builds download about 370 MB each; XWiki takes a few minutes to start.

```sh
docker compose -f test/labs/xwiki/compose.yaml up -d --build
python3 test/labs/xwiki/validate.py
docker compose -f test/labs/xwiki/compose.yaml down
```

The proof has Groovy print a random marker and a product two random
numbers make; nothing else runs.

## CVE-2024-21650 (`apps.xwiki-register`, intrusive)

Before 15.5.3 (14.10.17, 15.8), the self-registration page renders the
new user's name as wiki syntax in its success message. The check
registers an account (`yw<random>`, an `example.test` address; it stays,
as XWiki has no self-service deletion) whose first name is
`]]{{/html}}{{async}}{{groovy}}println(a*b){{/groovy}}{{/async}}`: 15.5.2
shows the product. Without `{{async}}` the Groovy macro is refused (the
Registration page's last author lacks programming rights in the demo
distribution), but the macro is still parsed; `{{async}}` lifts the
check, as the published exploit does. 15.5.3 shows the name as written.
The validator scans every server at `--level intrusive`, so each gets an
account.
