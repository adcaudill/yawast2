# Redmine: an authenticated scan of a Rails app

[Redmine](https://github.com/redmine/redmine) 5.0 (Ruby on Rails; pages
rendered on the server, Rails' delete links (`data-method="delete"`),
`_method` overrides, authenticity tokens, an administration area not under
`/admin/`, and a REST API), on SQLite, for an authenticated scan as its
administrator.

```sh
docker compose -f test/labs/redmine/compose.yaml up -d
test/labs/redmine/setup.sh                   # seeds once (seed.rb): admin, alice, a project with issues, a wiki
docker compose -f test/labs/redmine/compose.yaml exec -T redmine bundle exec rails runner /snapshot.rb > before.txt
YAWAST_LOGIN_PASSWORD=Scan-pass-12345 yawast scan http://127.0.0.1:8999/ --level intrusive \
  --enable inject.dom.browser --login-user admin --login-url http://127.0.0.1:8999/login
docker compose -f test/labs/redmine/compose.yaml exec -T redmine bundle exec rails runner /snapshot.rb > after.txt
diff before.txt after.txt
docker compose -f test/labs/redmine/compose.yaml down -v
```

Accounts: `admin` / `Scan-pass-12345` (administrator) and `alice` /
`Alice-pass-12345` (a project manager). `snapshot.rb` prints users,
projects (and their modules), members, settings (Redmine stores only those
changed from their defaults), roles, trackers, statuses, enumerations,
groups, issues, and content counts. Under a scan's load SQLite can be
locked, and a snapshot fail; take it again.

## Results

As of yawast 0.16.0 in development: about 55 minutes, 134,000 requests,
20,000 of them held (the administration area's forms). Findings: the Host
header reflected, the registration form's 8-character minimum, a source
map, and no security.txt; Redmine 5.0 has no injection a scan should find.
Nothing the snapshot covers was changed, except two of the project's time
tracking activities copied as its own (Redmine's project overrides, named
as before), which no request the log shows explains.

What the lab found and fixed (see the changelog):

- **The administration area.** The first scan saved Redmine's global
  settings (`/settings`), added about 100 trackers, 100 issue statuses,
  90 enumerations, and 165 groups, overwrote the project's modules, and
  changed its members. Redmine's administration isn't under `/admin/`: the
  scan now finds it from the page linked as "Administration" and the pages
  it links to, and sends them nothing but GETs. A form on a resource's
  settings page (`/projects/lab/settings`, whose forms PATCH
  `/projects/lab`) is held as the resource's settings, whatever it posts
  to; so are fields that set visibility, modules, and roles.
- **Memberships** were added through the new-member dialog, whose role
  checkboxes, unchecked, weren't sent: `/memberships` is held by its path.
- **A false password-change finding**: Redmine's current password is named
  plainly `password`, beside `new_password` and its confirmation.
- **528 findings of one header.** `X-Runtime` (a time, different on every
  response) was reported once per page.

Rails' delete links (`data-method="delete"`, labeled Delete) were held
from the start.
