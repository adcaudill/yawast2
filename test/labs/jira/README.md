# Atlassian Jira lab

Jira Software 8.1.0 (vulhub's image), 8.5.14 and 10.3.26 (Atlassian's),
for `apps.jira`. Jira 10 also uses the PostgreSQL here.

| Port | Jira | Expected |
|---|---|---|
| 10983 | 8.1.0 | `app.jira.cve-2026-21589`, `app.jira.cve-2021-26086` (certain), `app.jira.cve-2019-11581` (firm, with the contact form on) |
| 10984 | 8.5.14 | `app.jira.cve-2026-21589` |
| 10985 | 10.3.26 | nothing |

```sh
python3 test/labs/jira/validate.py   # starts, sets up and scans each group, about 20 minutes
docker compose -f test/labs/jira/compose.yaml down -v
```

**Setup.** `setup.py` walks the setup wizard:
1. The manual setup.
2. The database: Jira 8's built-in evaluation database, or this
   PostgreSQL for Jira 10, which no longer has one.
3. Atlassian's published "10 user Jira Software Data Center license,
   expires in 3 hours", read at run time from their timebomb licenses page.
4. `admin` / `lab-only-password`, and no mail.

The wizard matches each step on its form's action, not the URL, because
a post's response keeps the URL it was posted to.

With `--contact-form`, `setup.py` then turns the Contact Administrators
form on: it signs in, confirms the password (websudo), and resubmits the
general settings with `showContactAdministratorsForm=true`. It also adds
a dummy SMTP server (`localhost:25`), because the form stays "not yet
configured" without one.

**CVE-2026-21589.** `GET /download/resources/jira.webresources:color-picker-popup/images/..::..::..::..::..::WEB-INF::web.xml`
(watchTowr's request, where `::` stands for `/`) serves Jira's deployment
descriptor on 8.1.0 and 8.5.14. The report keeps only its
`display-name`, not its contents.

**CVE-2021-26086.** `/s/<random>/_/;/WEB-INF/web.xml` serves the same
file on 8.1.0 and answers 404 on 8.5.14. Asked directly,
`/WEB-INF/web.xml` is refused on every release.

Asked for gzip, Jira compresses these files but keeps the uncompressed
`Content-Length`, and the read then waits for bytes that never come. The
check sends `Accept-Encoding: identity` on these requests.

**CVE-2019-11581** is reported when the version is affected and
`/secure/ContactAdministrators!default.jspa` serves the form (`id="contact-administrators"`).
The form is off by default. The template is rendered into the mail the
form sends, so the proof would be that mail.

The same web resource code puts CVE-2026-21589 in Confluence, Bitbucket,
Bamboo and Crowd, each with its own resource path. `apps.confluence` and
`apps.bitbucket` check theirs with the same shared helper; see those labs.
