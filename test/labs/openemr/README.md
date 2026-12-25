# OpenEMR 5.0.1

[OpenEMR](https://www.open-emr.org/) 5.0.1 patch 6 (PHP, on MariaDB), a medical records
system with 10 published cross-site scripting and SQL injection flaws in inputs this lab
reaches. Like the [Dolibarr lab](../dolibarr/), it measures the generic injection checks on
an application none of them was written against.

```sh
docker compose up -d                # http://127.0.0.1:10971/
python3 setup.py                    # a patient, an encounter, and a document
python3 score.py --prove            # shows that each flaw works, by hand-written requests
YAWAST_LOGIN_PASSWORD=Scan-pass-12345 yawast scan http://127.0.0.1:10971/ --level intrusive \
  --login-user admin --login-url 'http://127.0.0.1:10971/interface/login/login.php?site=default' \
  -f json -o report.json
python3 score.py report.json        # shows which of them the scan found
docker compose down -v
```

Prove the flaws and scan on separate, fresh labs: both write to it.

## Results

With the flawed inputs named by `--param`, which takes about 7 minutes, yawast finds 2 of the 10
(1 when the lab was made), and 3 with `--destructive`. `usergroup_admin.php` and
`forms_admin.php` are held by the safety filter without it, and nothing the crawl reaches links
to `eye_mag/view.php`, `ajax_code.php`, or `patient_select.php`. `controller.php`'s `patient_id` is
tested and missed. `non_reported.php`'s `form_code` was missed because its form was sent without
what its script sets; that is fixed, and not yet rescanned here.

Two things here once kept a scan from seeing the application at all. A registration dialog
opens over the sign-in form and takes the keys typed into it, and the menu is drawn by a
script from data in the page, so no link leads to the pages it lists.
