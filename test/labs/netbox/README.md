# NetBox: an authenticated scan of a Django app on PostgreSQL

[NetBox](https://github.com/netbox-community/netbox) 4.1 (Python and
Django; pages rendered on the server with HTMX, Django's CSRF and sessions,
a REST API with OpenAPI, GraphQL, and add, edit, import, and bulk forms for
hundreds of kinds of record), on PostgreSQL and Redis, for an authenticated
scan as its superuser. PostgreSQL keeps up with a scan's pace, as SQLite
(Mealie's, Redmine's) didn't.

```sh
docker compose -f test/labs/netbox/compose.yaml up -d
python3 test/labs/netbox/setup.py            # sites, devices, IP addresses, alice
python3 test/labs/netbox/snapshot.py > before.txt
YAWAST_LOGIN_PASSWORD=Scan-pass-12345 yawast scan http://127.0.0.1:9003/ --level intrusive \
  --enable inject.dom.browser --login-user scanadmin --login-url http://127.0.0.1:9003/login/ --trace trace.jsonl
python3 test/labs/netbox/snapshot.py > after.txt && diff before.txt after.txt
docker compose -f test/labs/netbox/compose.yaml down -v
```

Accounts: `scanadmin` / `Scan-pass-12345` (superuser; API token
`0123456789abcdef0123456789abcdef01234567`) and `alice` /
`Alice-pass-12345` (may view sites, devices, and IP addresses).
`snapshot.py` prints users, groups, permissions, tokens, what sends or
fetches (webhooks, event rules, data sources), scripts, custom fields and
links, export and config templates, saved filters, tags, config revisions,
and the original sites, devices, and IP addresses.

## Results

What the lab found and fixed (see the changelog):

- **Configuration.** The first scan made API tokens, a custom field, and
  eleven configuration revisions (NetBox's live settings). Tokens, config
  revisions, custom fields and links, export and config templates, event
  rules, data sources, and scripts are held now.
- **Filters taken for changes.** A list's filter links (`?role_id=1`) were
  held as setting a role (169 pages not crawled): fields that set a state or
  a role are judged only in requests that write.
- **Wasted requests.** Django's `csrfmiddlewaretoken` field identifies it,
  and so Python, certainly: code injection's PHP, Ruby, Perl, and Node.js
  payloads (most of its 37,000 requests) aren't sent.
- **The creation budget** counted edit forms answered again with errors
  (the IDs an HTML page embeds), and missed forms that redirect to the
  record they made: it counts JSON's IDs and Post/Redirect/Get now.
- **Noise.** A cookie on cacheable pages was a finding a page (452); the
  manual's example addresses were internal-address findings.

NetBox 4.1 has no injection a scan found. Findings: GraphQL introspection
and its IDE, the Host header reflected, Swagger UI's and Bootstrap's
libraries, a source map, and its own records' addresses (an IP address
manager shows them, by design).
