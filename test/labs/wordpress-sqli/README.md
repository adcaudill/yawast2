# WordPress plugin SQL injection lab

WordPress 6.4 with plugins whose SQL injections need no account, each site
set up by wp-cli (`setup.sh`, the plugins' release zips from
wordpress.org), for the generic `inject.sqli` and
`apps.wordpress-fastest-cache` and `apps.wordpress-notificationx`.

| Port | Site | Expected |
|---|---|---|
| 10203 | Paid Memberships Pro 2.9.7, LearnPress 4.2.5.7, WP Fastest Cache 1.2.1 (its cache on), NotificationX 2.8.2, Secure Copy Content Protection 2.8.1, Perfect Survey 1.5.1, WooCommerce 5.5.0, Simple File List 3.2.7 | `inject.sqli` on `/wp-json/pmpro/v1/order` `code` (CVE-2023-23488) and `/wp-json/lp/v1/courses/archive-course` `order_by` (CVE-2023-6567), time-based; `app.wordpress.cve-2023-6063` (certain); `app.wordpress.cve-2024-1698` (firm); `inject.sqli` on `admin-ajax.php` `sccp_id[]` (CVE-2021-24931) and `question_id` (CVE-2021-24762); `app.wordpress.cve-2021-32790` (WooCommerce); `inject.path-traversal` on Simple File List's `eeFile` (CVE-2022-1119) |
| 10205 | LearnPress 4.2.7 | `inject.sqli` on `/wp-json/learnpress/v1/courses` `c_only_fields` (CVE-2024-8522) and `c_fields` (CVE-2024-8529) |
| 10204 | Paid Memberships Pro 2.9.8, LearnPress 4.2.7.1, WP Fastest Cache 1.2.2, NotificationX 2.8.3, Secure Copy Content Protection 2.8.2, Perfect Survey 1.5.2, WooCommerce 5.5.1, Simple File List 3.2.8 | nothing |

Each site has two LearnPress courses (its course list loads them with a
script, from `archive-course`).

```sh
docker compose -f test/labs/wordpress-sqli/compose.yaml up -d
docker compose -f test/labs/wordpress-sqli/compose.yaml wait setup-vulnerable setup-fixed setup-learnpress427
python3 test/labs/wordpress-sqli/validate.py
docker compose -f test/labs/wordpress-sqli/compose.yaml down -v
```

How each is reached:

- **Paid Memberships Pro's order route** is in the REST index but declares
  no parameters, and answers 401 until it's sent `code`: `discovery.wp-rest`
  keeps such refused routes, and `discovery.params` finds the name that
  opens it (`code`). `discovery.product-endpoints` also gives the route
  with `code` where the plugin's readme is served. The query runs the code
  through three queries, so each sleep runs three times: time-based
  confirmation asks for a third of the delay (9 seconds for 3 timed out
  its doubled probe before).
- **LearnPress's `archive-course` route** isn't in the REST index (its course
  list's script calls it), and the script sends `order_by` only when a
  visitor changes the sort: `discovery.product-endpoints` gives the route
  with `order_by` where LearnPress's readme is served.
- **LearnPress's `c_only_fields` and `c_fields`** aren't declared by its
  courses route: the catalog gives each on its own (with `c_only_fields`
  set, `c_fields` isn't read), with a column (`ID`) as the sample; a word
  that isn't a column fails the query before any sleep.
- **WP Fastest Cache** takes the user name from any `wordpress_logged_in`
  cookie, which a visitor is never set, so the generic check doesn't send
  it: `apps.wordpress-fastest-cache` does, balanced
  (`yw" OR (SELECT(1)FROM(SELECT(SLEEP(3)))a) OR "`), as the query goes on
  over lines a comment wouldn't end. The plugin's option to skip the cache
  for signed-in users (`wpFastestCacheLoggedInUser`) returns before the
  query.

The comment form answers 429 to comments posted within 15 seconds of the
last (WordPress's flood limit). yawast slowed the whole scan for it until
it kept each path's refusals to that path: a path that alone keeps
refusing, each time for five seconds or more, is given up on (its requests
get no answer), so the rest of the scan isn't paused for it. A scan of a
site took over an hour, stalled; it takes about nine minutes now.

## NotificationX (CVE-2024-1698)

Its analytics route (`POST /wp-json/notificationx/v1/analytics`, open to
anyone) puts `type` into ``UPDATE stats SET `<type>` = `<type>` + 1 WHERE
nx_id = ... AND created_at = ...``. The generic `inject.sqli` doesn't
report it, rightly: its time-based payloads that close the backtick end
the statement with a comment, which would drop the `WHERE` and update every
row, so they aren't sent to requests that aren't idempotent.
`apps.wordpress-notificationx` (intrusive) sends a type that keeps the
statement whole: ``clicks`=`clicks`+(SELECT 0 FROM (SELECT SLEEP(n))x),`clicks`=`clicks``,
the column set to itself plus a subquery that sleeps (run twice: the type
appears twice), and to itself again. It updates only the row a click
would. The plugin is recognized by its REST namespace's routes; its readme
isn't served.

## Secure Copy Content Protection and Perfect Survey (admin-ajax)

Both answer visitors through `admin-ajax.php` actions nothing links to,
so the product endpoints catalog names them where each plugin's readme
is served: `ays_sccp_results_export_file` with `sccp_id[]` (CVE-2021-24931,
before 2.8.2) and `get_question` with `question_id` (CVE-2021-24762,
before 1.5.2). Perfect Survey answers 404 for a question that doesn't
exist (the lab has none), which the catalog would take for a missing
endpoint: its entry is marked `any_status`. Both are time-based.

Not shown: Title Experiments Free's CVE-2022-0784 (wordpress.org's
oldest release, 9.0.1, already casts `id`), and WP Statistics'
CVE-2022-0651 (13.1.5's hit route, in its cache-compatibility mode,
recorded hits with a page type and ID that sleep, but didn't run the page
query in the lab).

## WooCommerce (CVE-2021-32790) and Simple File List (CVE-2022-1119)

- **WooCommerce**'s Store API (`/wp-json/wc/store/products/collection-data`)
  decodes an attribute count's `taxonomy` twice more, with `rawurldecode`,
  before it reaches SQL: only a payload encoded three times, with spaces as
  `%20` (`%252522%252529%252520OR...`), sleeps. The generic SQL injection
  check encodes once, and doubling every payload for one product's quirk
  isn't worth the requests, so `apps.woocommerce` sends that one, timed.
- **Simple File List**'s download script
  (`includes/ee-downloader.php?eeFile=`) refuses `../` but serves an
  absolute path: `inject.path-traversal` finds it with `/etc/passwd`,
  through the product endpoints catalog (the plugin's readme recognizes
  it). 3.2.8 removed the script.

Not shown: WPS Hide Login's CVE-2021-24917 (1.8.8, wordpress.org's
closest release to the fix, didn't reveal the hidden login page through
the paths the fix changed; 1.9.1 did through `/wp-admin/?wc-ajax=1`, a
later flaw) and Ultimate Member's CVE-2024-1071 (its member directory is
created by its setup wizard, which the lab doesn't run).
