# Dolibarr 7.0.5

[Dolibarr](https://www.dolibarr.org/) 7.0.5 (PHP, on MariaDB), an ERP with 22 published
cross-site scripting and SQL injection flaws in inputs this lab reaches. It measures the
generic injection checks on an application none of them was written against: the scan gets
the site's root and an account, and no hint of where the flaws are.

```sh
docker compose up -d --build        # http://127.0.0.1:10961/
python3 setup.py                    # modules, a customer, a product, a project, an order
python3 score.py --prove            # shows that each flaw works, by hand-written requests
YAWAST_LOGIN_PASSWORD=Scan-pass-12345 yawast scan http://127.0.0.1:10961/ --level intrusive \
  --login-user admin --login-url http://127.0.0.1:10961/ -f json -o report.json
python3 score.py report.json        # shows which of them the scan found
docker compose down -v
```

Prove the flaws and scan on separate, fresh labs: both write to it.

## Results

With the flawed inputs named by `--param`, which takes about 8 minutes, yawast finds 11 of the 22
(3 when the lab was made), and 13 with `--destructive`. The rest are:

- in forms and links the safety filter holds, as they change users, limits, or dictionaries
  (`user/card.php`, `admin/limits.php`, `dict.php`'s `rowid`): `--destructive` tests them;
- on pages nothing links to (`public/notice.php`, `public/error-404.php`,
  `accountancy/customer/card.php`);
- in inputs shown only in some states (`lt1`, for a company in Spain; `facid`, for a payment to
  validate).

A scan of everything runs far longer: Dolibarr answers one request at a time for a session.

Dolibarr refuses requests holding some attack strings (`<script`, `onerror=`, `union select`)
before its pages see them, which is part of what is measured.
