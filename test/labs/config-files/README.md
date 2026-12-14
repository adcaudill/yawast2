# Configuration and state files served as files

A project directory served as the web root, holding the files that
deployments leave behind, every value in them made up; and PHP sites whose
web root is the Composer project, so `vendor/` is served.

| Port | Server | |
|---|---|---|
| 9206 | nginx, `root` the project directory | every file served |
| 9207 | Apache httpd 2.4, the same directory | `.ht*` files denied (the default) |
| 9208 | PHP 7.0 and Apache, PHPUnit 5.6.2 in a served `vendor/` | CVE-2017-9841 |
| 9209 | the same with PHPUnit 5.7.27 | fixed: `eval-stdin.php` reads `php://stdin` |

The files: `terraform.tfstate`, `.terraform/terraform.tfstate`,
`WEB-INF/web.xml`, `.idea/workspace.xml` and `dataSources.xml`,
`.htaccess`, `web.config`, `appsettings.json`, `phpunit.xml.dist`,
`application.properties`, `docker-compose.yml`, `.gitlab-ci.yml`, and
`config/database.yml`.

```sh
docker compose -f test/labs/config-files/compose.yaml up -d --build
for p in 9206 9207 9208 9209; do
  yawast scan http://127.0.0.1:$p/ --checks 'recon.*,discovery.crawl,discovery.files,apps.phpunit'
done
docker compose -f test/labs/config-files/compose.yaml down
```

## Results

| Port | Found |
|---|---|
| 9206 | `http.files.terraform-state`, `http.files.web-inf`, `http.files.ide-config`, `http.files.credentials` (`config/database.yml`), and `http.files.config` for `.htaccess`, `web.config`, `appsettings.json`, `phpunit.xml.dist`, `application.properties`, `docker-compose.yml`, and `.gitlab-ci.yml` |
| 9207 | the same, but `.htaccess` |
| 9208 | `app.phpunit.cve-2017-9841`: the posted PHP's product came back |
| 9209 | nothing |

Notes:

- Rules reported once per scan (Terraform state, IDE files) name the
  first file found: `.terraform/terraform.tfstate` and `dataSources.xml`
  match too.
- The stock Apache image serves `cgi-bin/test-cgi` as text when CGI is
  off. Its source holds `CGI/1.0 test script report:`, which the probe
  used to take for the script's output; it now needs a substituted value
  (`SERVER_SOFTWARE = Apache/...`, not `$SERVER_SOFTWARE`).
