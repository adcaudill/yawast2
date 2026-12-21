# GLPI lab

GLPI's release archives on PHP 8.1 with Apache (not installed: the files
it ships are what matter), for `apps.glpi` (CVE-2022-35914).

| Port | GLPI | Expected |
|---|---|---|
| 10756 | 10.0.2 | `app.glpi.cve-2022-35914` (certain) |
| 10757 | 10.0.3 | nothing (the page removed: 404) |

```sh
docker compose -f test/labs/glpi/compose.yaml up -d --build
python3 test/labs/glpi/validate.py
docker compose -f test/labs/glpi/compose.yaml down
```

GLPI bundled htmLawed with its test page,
`vendor/htmlawed/htmlawed/htmLawedTest.php`, which calls the function
named in its `hook` option (the field `hhook`) on the text. The page
wants its anti-CSRF token and its session (`sid`, set twice on the first
visit: the second is the session's) posted back. htmLawed calls the hook
with three arguments (the text and two arrays), which most string
functions refuse on PHP 8; the published proof uses `exec`. The check
uses `sprintf`, which takes any number: text holding `%%` comes back with
one `%`, and unchanged with no hook (the control). No command runs.
