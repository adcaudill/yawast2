# wp2shell lab

Real WordPress releases, for validating `apps.wordpress.wp2shell`
(CVE-2026-63030, CVE-2026-60137): an unauthenticated SQL injection through
a misaligned REST batch request, which the public exploit turns into an
administrator account and code execution. xenon simulates it for the
integration suite (`wordpress-wp2shell`); this lab is the reference.

| Site | Port | WordPress | Expected |
|---|---|---|---|
| wp701 | 8991 | 7.0.1 | vulnerable |
| wp701-plain | 8992 | 7.0.1, plain permalinks (the API only at `?rest_route=`) | vulnerable |
| wp694 | 8993 | 6.9.4 | vulnerable |
| wp702 | 8994 | 7.0.2 | fixed |
| wp695 | 8995 | 6.9.5 (6.9.4, updated by wp-cli: there's no 6.9.5 image) | fixed |
| wp683 | 8996 | 6.8.3 | not vulnerable to the chain (core doesn't reach the injection), and not probed: the probe crashes it |
| wp701-hidden | 8997 | 7.0.1, its version hidden everywhere | vulnerable, found by the REST API's 6.9 namespace |
| wp683-hidden | 8998 | 6.8.3, its version hidden | not probed, with a note |
| wp701-empty | 8999 | 7.0.1, no published post | the misalignment only (firm): the injection shows only with a post to list |

Core auto-updates are off on every site. The hidden-version sites run a
must-use plugin ([mu-plugins/hide-version.php](mu-plugins/hide-version.php))
that drops the generator tag and `ver=` from core scripts and styles (with
`CONCATENATE_SCRIPTS` off, as `load-styles.php` adds it past the filters),
and `readme.html` is removed.

## Running it

```sh
docker compose -f test/labs/wp2shell/compose.yaml up -d
docker compose -f test/labs/wp2shell/compose.yaml wait setup   # installs the sites, once
python3 test/labs/wp2shell/probe.py "$(which yawast)"
docker compose -f test/labs/wp2shell/compose.yaml down -v
```

`probe.py` scans each site (`recon.root`, `discovery.crawl`,
`apps.wordpress`, `apps.wordpress.wp2shell`), counts the PHP fatal errors
in the site's log before and after (a scan must cause none), and compares
the verdicts with `expected.json`.

## How the check works

In 6.9.0-6.9.4 and 7.0.0-7.0.1, `serve_batch_request_v1()` records a
sub-request whose path doesn't parse (`///`) as an error, but skips it when
matching handlers, while dispatch indexes the handlers by position: every
later sub-request runs with the next one's handler, after its parameters
were validated against its own route. The batch route needs no
authentication. Nested twice (GET isn't allowed at the top), a request for
one post runs with the posts list's handler, which hands `author_exclude`
to `WP_Query` as `author__not_in`; a string there skips `absint` and is
concatenated into `post_author NOT IN (...)`. 7.0.2 and 6.9.5 keep the
handlers aligned (`$matches[] = $single_request;`) and refuse re-entrant
dispatch; every release also parses `author__not_in` with
`wp_parse_id_list()`.

The check sends, to `wp-json/batch/v1` or `?rest_route=/batch/v1`:

```json
{"requests": [
  {"method": "POST", "path": "///"},
  {"method": "POST", "path": "/wp/v2/posts", "body": {"requests": [
    {"method": "POST", "path": "///"},
    {"method": "GET", "path": "/wp/v2/posts/<an ID no post has>?author_exclude=<condition>"},
    {"method": "GET", "path": "/wp/v2/posts"}]}},
  {"method": "POST", "path": "/batch/v1", "body": {"requests": []}}]}
```

1. Without `author_exclude`: the request for a post that doesn't exist
   answers with the posts list. That's the misalignment (CVE-2026-63030).
2. With `author_exclude=0) AND (n=n) AND post_author NOT IN (0` and
   `(n=m)`: the list for the true condition, none for the false one, twice.
   That's SQL the visitor wrote, run by the database (CVE-2026-60137). The
   condition closes the `NOT IN` list and reopens it, so nothing is
   commented out: the rest of the query, published posts only, still
   applies, and only published posts can show in the evidence.

The outer request's middle sub-request, which would create a post, runs
with the batch handler on a vulnerable site, and is refused on a fixed one:
nothing is written. Measured: posts, users, options, and user meta are
unchanged after a scan of wp701.

Before 6.9, a sub-request path that doesn't parse crashes the batch
handler (a PHP fatal error: `WP_Error::get_method()`), so the check sends
nothing unless the site shows 6.9 or later: its version, or, with the
version hidden, the Abilities API's REST namespace (`wp-abilities/v1`), new
in 6.9. Each WordPress install on the site is checked.

## Results

As of yawast 0.16.0 in development:

| site | verdict | sql injection | endpoint | fatal errors caused |
|---|---|---|---|---|
| wp701 | certain | confirmed | /wp-json/batch/v1 | 0 |
| wp701-plain | certain | confirmed | /?rest_route=/batch/v1 | 0 |
| wp694 | certain | confirmed | /wp-json/batch/v1 | 0 |
| wp702 | - | - | - | 0 |
| wp695 | - | - | - | 0 |
| wp683 | - | - | - | 0 |
| wp701-hidden | certain | confirmed | /wp-json/batch/v1 | 0 |
| wp683-hidden | - (noted: not tested) | - | - | 0 |
| wp701-empty | firm | not confirmed | /wp-json/batch/v1 | 0 |

## Gaps

- **6.8.0-6.8.5** have the SQL injection (CVE-2026-60137) but no
  misalignment: only a plugin or theme that passes a string to
  `author__not_in` exposes it, which the check doesn't look for.
  `software.versions` reports these releases as outdated.
- **A 6.8 site with its version hidden** and the Abilities API feature
  plugin (which adds the 6.9 namespace) would be probed, and the batch
  handler would crash (a PHP fatal error; WordPress's recovery mode
  doesn't email for errors in core).
