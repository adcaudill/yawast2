# Stored XSS

A small application showing how stored XSS happens, and real applications
with known stored XSS, for `inject.xss.stored`.

| Service | Port | What |
|---|---|---|
| app | 8661 | Flask and SQLite ([app/app.py](app/app.py)): see below |
| helpdesk | 8666 | Flask ([app/helpdesk.py](app/helpdesk.py)): values shown to another account, or drawn by a script; see below |
| wackopicko | 8662 | WackoPicko, built for "Why Johnny Can't Pentest" (Doupé, Cova, Vigna, DIMVA 2010): the guestbook, and picture comments that are previewed, then created. amd64 |
| dvwa | 8663 | DVWA's stored XSS guestbook (`vulnerabilities/xss_s`), at the level in `DEFAULT_SECURITY_LEVEL` |
| gogs | 8664 | Gogs 0.12.8: CVE-2022-31038, a user's full name unescaped on a repository's issue list |
| mantis | 8665 | MantisBT 2.15.0: CVE-2018-14504, a saved filter's name unescaped in an attribute, past `strip_tags`. amd64 |

The application's pages:

| Page | Stored, then shown | Expected |
|---|---|---|
| `/guestbook` | on the same page, as posted | found |
| `/comments` | after a CSRF token, a redirect, in a single-quoted attribute escaped without `'` | found |
| `/profile` | on `/members`, in a script with quotes escaped | found (inferred: `</script>` would end it) |
| `/feedback` | after a filter that strips `<script>` only | found |
| `/reviews` | after bleach's allowlist | clean |
| `/links` | a `type=url` field, as a link | found (`javascript:`) |
| `/api/notes` (OpenAPI at `/openapi.json`) | on `/notes`, as posted | found |
| `/suggestions` | never: held for moderation | clean |
| `/articles/new` | on a page of its own, `/articles/<n>`, as sent; every test makes a record | found |
| `/memos/new` | on a page of its own, encoded | clean |
| `/safe-guestbook` | encoded | clean |

The help desk's, sent by `customer`; `agent` signs in as the second account:

| Page | Stored, then shown | Expected |
|---|---|---|
| `/ticket` | to the agent only, on `/agent/tickets`, as sent | found |
| `/complaint` | to the agent only, encoded | clean |
| `/company` | never; put in SQL by the agent's `/agent/invoices` | found (second-order SQL injection) |
| `/chat` | by the page's script, with `innerHTML` | found |
| `/wall` | by the page's script, with `textContent` | clean |

## Running it

```sh
docker compose -f test/labs/stored-xss/compose.yaml down -v   # stored test content stays otherwise
docker compose -f test/labs/stored-xss/compose.yaml up -d --build
python3 test/labs/stored-xss/setup.py     # installs Gogs, DVWA's database, and MantisBT
python3 test/labs/stored-xss/probe.py "$(which yawast)"
```

`probe.py` scans each at `--level intrusive`, signed in where the
vulnerability needs it (WackoPicko's `scanner1`, DVWA's `admin`, Gogs's
`labowner`, MantisBT's `administrator`, whose sign-in asks for the name and
the password on two pages).

## What it showed

Every expected finding, and nothing else (expected.json): all seven of the
application's, WackoPicko's two, DVWA's at each level (low: both fields;
medium and high: the name only, as its source says), Gogs's
CVE-2022-31038 (seen by anyone), and MantisBT's CVE-2018-14504.

What the real applications taught the check, in the order they did:

- **WackoPicko**: a search page's URL with the seed in it is a reflection,
  not a place it's stored; sign-in forms aren't seeded (a failed sign-in
  counts toward a lockout). Picture comments are previewed, then created
  with a second form: the check submits a confirmation step (a form with
  nothing to fill in whose button says it publishes, that wasn't on the
  page before), but never one the safety filter holds (Cancel, which
  deletes the preview). The paper found that "the stored XSS vulnerability
  that required a confirmation step was also missed by every scanner".
- **DVWA**: its form has Sign and Clear buttons; the safety filter held the
  whole form for Clear. The crawler now tests a form with its harmless
  button alone, as a browser sends only the one pressed (for every check).
  Its name column is 100 characters: the whole probe (165) made the
  database refuse the row, so seeds fit `maxlength`, and are retried with
  a short probe (80) and then a plain marker where none is found.
- **Gogs**: a settings form holds the username: seeding it would rename the
  account, so filled-in identifiers (usernames, emails, repository names,
  ids) are left as they are, and display text (`full_name`) is seeded. The
  migration form makes the server clone an address; forms with a field
  like that aren't seeded. Forms that enable two-factor sign-in, add SSH
  keys, or create tokens are now held for every check. The full name is
  shown on many pages, most of them encoded: the free proof (the seed's
  own element) is looked for on every page, then payloads go where the
  probe shows the best chance. Who sees it is checked with the payload that
  proved it (a later submission replaces a profile field's seed).
- **MantisBT**: its sign-up asks for no password (it mails one), so
  registration and sign-in forms are recognized by what they say too. Its
  administration forms (users, configuration, tokens) are now held for
  every check. Saving a filter is a button that leads to the form, which
  is fetched with GET; each filter gets its own edit page, reached by an
  Edit button that the crawl never saw. Links new since the crawl are those
  a page didn't have when the crawl saw it, compared without their
  per-load tokens; a payload's own page is the new link on the parent
  with the seed's page's path (a new project's link would switch the
  view). Revisiting goes one URL per page first, so a page's alphabetical
  variants don't crowd out the rest.

BookStack before 0.29.2 (CVE-2020-11055) isn't in the lab: its comments'
HTML is built by the browser and sent in a JSON field the page's script
fills in, which a scan reaches only through an API description that
includes it.

## MantisBT's reflected XSS (CVE-2018-16514)

The same MantisBT 2.15.0 for the generic `inject.xss`:
`view_filters_page.php` writes its own address, PATH_INFO included, into
its links unescaped (`/view_filters_page.php/"><b>x</b>`), for any signed-in
user. `inject.xss` adds a segment after the site's scripts (PHP, CGI) and
finds it there, certain.

```sh
python3 test/labs/stored-xss/setup.py mantis
python3 test/labs/stored-xss/reflected.py "$(which yawast)"
```

The scan starts at the bug list (`view_all_bug_page.php`), which links to
the filters page; from the root, the crawl's budget runs out before it.
The page writes the address only without its query (`static=1` is a
variant without those links), so the segment is added to the script alone.
No fixed release is in the lab.
