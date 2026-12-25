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

Dolibarr refuses requests holding some attack strings (`<script`, `onerror=`, `union select`)
before its pages see them, which is part of what is measured.
