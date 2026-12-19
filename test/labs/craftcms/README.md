# Craft CMS lab

Craft CMS for `apps.craftcms` (CVE-2023-41892).

| Port | Craft | Expected |
|---|---|---|
| 10726 | 4.4.14 (vulhub's image) | `app.craftcms.cve-2023-41892` (certain) |
| 10727 | 4.4.15 (vulhub's image updated with Composer, `fixed/`) | nothing (400) |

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
