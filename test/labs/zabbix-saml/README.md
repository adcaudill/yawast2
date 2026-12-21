# Zabbix SAML lab

Zabbix's frontend from the official images, each with its own server and
database (MySQL 8.0, `utf8` as Zabbix 5.4 wants, InnoDB strict mode off
for its wide rows), with SAML sign-in turned on by `setup.sh` (an IdP that
isn't there: the bypass never reaches it) and throwaway SP and IdP
certificates made at start (the `certs` service), for `apps.zabbix-saml`
(CVE-2022-23131).

| Port | Zabbix | Expected (at `--level intrusive`) |
|---|---|---|
| 10918 | 5.4.8 | `app.zabbix.cve-2022-23131` |
| 10919 | 5.4.9 | nothing |

```sh
docker compose -f test/labs/zabbix-saml/compose.yaml up -d
sh test/labs/zabbix-saml/setup.sh
python3 test/labs/zabbix-saml/validate.py
docker compose -f test/labs/zabbix-saml/compose.yaml down -v
```

The frontend's session cookie, `zbx_session`, is base64 JSON; 5.4.8
checks its signature for the session id only, and `index_sso.php` takes
the user from its `saml_data` when SAML is on. The check, where the
sign-in page offers SAML, sends
`{"saml_data":{"username_attribute":"Admin"},"sessionid":"","sign":""}`:
5.4.8 redirects to the dashboard with a session for Admin (the check
confirms its Sign out link) and the check signs it out at once
(`index.php?reconnect=1`). 5.4.9 answers that the visitor isn't signed
in. The SAML library is built before the cookie is read, so it needs its
settings and certificates: the image reads the certificates from
`/etc/zabbix/web/certs`.
