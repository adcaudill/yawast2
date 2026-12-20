# Craft CMS lab

Craft CMS for `apps.craftcms` (CVE-2023-41892, CVE-2025-32432,
CVE-2024-56145).

| Port | Craft | Expected |
|---|---|---|
| 10726 | 4.4.14 (vulhub's image) | `app.craftcms.cve-2023-41892` (certain), `app.craftcms.cve-2025-32432` |
| 10727 | 4.4.15 (vulhub's image updated with Composer, `fixed/`) | `app.craftcms.cve-2025-32432` |
| 10822 | 5.5.1.1 (vulhub's image) | `app.craftcms.cve-2025-32432`, `app.craftcms.cve-2024-56145` (firm) |
| 10823 | 5.6.17 (vulhub's 5.5.1.1 updated with Composer, `fixed/`) | nothing |

```sh
docker compose -f test/labs/craftcms/compose.yaml up -d --build
python3 test/labs/craftcms/validate.py
docker compose -f test/labs/craftcms/compose.yaml down
```

Each has its own MySQL; `install.sh` points Craft at it and installs it
on first start (admin / lab-admin-password).

`conditions/render` is open to anyone and builds a condition from the
posted `config`; Yii attaches any behavior the config names
(`"as <name>": {"class": ...}`), so the check names Guzzle's `FnStream`
with `phpcredits` as its close function. The destructor calls it, and
PHP's credits page (`<h1>PHP Credits</h1>`) comes before Craft's error
page, in dev mode and in production (checked with `DEV_MODE=false` and
`CRAFT_ENVIRONMENT=production`). A plain condition, the control, has no
credits; 4.4.15 refuses the config with a 400. The site names itself in
`X-Powered-By: Craft CMS`, which the check looks for first.

**CVE-2025-32432.** The image transform action
(`?p=admin/actions/assets/generate-transform`) needs only the CSRF token
the login page hands out, and builds the transform from the request's
`handle`, behaviors included: the same `FnStream` calling `phpcredits`.
A plain transform is the control. 4.4.15 still has it (fixed in 4.14.15);
5.6.17 doesn't. vulhub publishes no 5.6.16 image, so the 5.x pair is
5.5.1.1 against it updated to 5.6.17.

**CVE-2024-56145.** With PHP's `register_argc_argv` on (as PHP's Docker
images ship), Craft 5 before 5.5.2 reads its options from the query
string. The check asks the home page with `?--templatesPath=` a random
directory under `/proc` (which can't exist or be made): 404, twice, where
the page and a single-dash control answer 200. 4.4.14 doesn't show it:
Craft 4 creates the directory an option names, then resolves it with
`realpath`, so a directory that can't be made is ignored (hence `/proc`,
so that it never creates one).
