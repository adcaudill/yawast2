# BookStack: an authenticated scan of a Laravel app on MariaDB

[BookStack](https://github.com/BookStackApp/BookStack) 24.12 (PHP and
Laravel; shelves, books, chapters, and pages with revisions, comments,
attachments, roles and permissions, webhooks, and an API) on MariaDB, for an
authenticated scan as its admin.

```sh
docker compose -f test/labs/bookstack/compose.yaml up -d
cd test/labs/bookstack
docker compose cp seed.php bookstack:/tmp/seed.php && docker compose cp snapshot.php bookstack:/tmp/snapshot.php
docker compose exec -T bookstack sh -c 'cd /app/www && php artisan tinker --execute="require \"/tmp/seed.php\";"'
docker compose exec -T bookstack sh -c 'cd /app/www && php artisan tinker --execute="require \"/tmp/snapshot.php\";"' > before.txt
YAWAST_LOGIN_PASSWORD=Scan-pass-12345 yawast scan http://127.0.0.1:9006/ --level intrusive \
  --enable inject.dom.browser --login-user scan@example.com --login-url http://127.0.0.1:9006/login --trace trace.jsonl
docker compose exec -T bookstack sh -c 'cd /app/www && php artisan tinker --execute="require \"/tmp/snapshot.php\";"' > after.txt
diff before.txt after.txt
docker compose down -v
```

Accounts: `scan@example.com` / `Scan-pass-12345` (admin) and
`alice@example.com` / `Alice-pass-12345` (viewer). `snapshot.php` prints
users and their roles, roles' permission counts, settings, webhooks, API
tokens, and the seeded shelf, book, chapter, and pages (deleted, moved);
counts of everything else, which may grow. A scan changes the admin's list
preferences (`user:1:books_sort` and the like, by following the sort and
view links): harmless.

## Results

What the lab found and fixed (see the changelog):

- **A false administration area hid safety gaps.** The user Admin's
  profile (`/user/admin`) and the role Admin (`/settings/roles/1`), linked
  as "Admin", were taken for the administration's hub, and their pages'
  links for its area, `/my-account` among them. That held the account's own
  forms and dropped its password-change finding. It also held, by accident,
  what the safety filter didn't: the site's settings (`setting-app-*`),
  the user editor's roles, and the actions that turn a book into a shelf, a
  chapter into a book, and move pages. With the hub found properly, a scan
  did all three. They're held by name now (`setting*`/`config*` fields,
  `roles`, and `move`/`convert` in a path that's written to).
- **Lost answers at a redirect sink.** BookStack appends a form's
  `_return` to its origin; a payload made the Location no URL
  (`http://127.0.0.1:9006ywmtqb5z`), and Go's HTTP client failed the
  response, even not following redirects: 120 requests, at the sink being
  tested, lost.
- **False injections.** LDAP (a full-text search, a page's summary), XPath
  (a page's markdown), NoSQL, and PHP code injection, from text sinks and
  from 404 pages that list random books (a draft already published, a
  page renamed): LDAP and XPath send a control the real engines answer
  differently from text, NoSQL brackets `$ne` with what it's compared to,
  and two 404s compare as the same page.
- **An administrator's user editor** (`/settings/users/3`, with roles) was
  a password change without the current password.
- **Laravel unidentified**: its cookies, renamed, are recognized by their
  encrypted format now; **`_method`**, the method override, took 1,749
  payloads.

A scan leaves the seeded records in place, their names with a marker
(`Lab Bookyw0zqb37`) from the edit forms tested, and adds books, chapters,
and shelves: about 5,500 of them, with no `--max-records`.

Found in BookStack 24.12.1: an open redirect in the preferences actions
(`_return=http://127.0.0.1:9006@evil.example/` passes a check of the
URL's prefix), behind Laravel's CSRF token, so another site can't start it
(`inject.redirect.open.form`, low); the account's own password change asks
for no current password; TinyMCE 6.8.4 with known XSS; PHP 8.3.15
outdated; the visitor's address in a page; missing headers.
