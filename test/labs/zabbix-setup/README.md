# Zabbix setup lab

Zabbix's web front end from the official images, configured as after
installation, each with its own MySQL and server (the server creates the
database and schema on first start), for `apps.zabbix-setup`
(CVE-2022-23134).

| Port | Zabbix | Expected |
|---|---|---|
| 10758 | 5.4.8 | `app.zabbix.cve-2022-23134` (certain) |
| 10759 | 5.4.9 | nothing |

```sh
docker compose -f test/labs/zabbix-setup/compose.yaml up -d   # the schema takes a few minutes
python3 test/labs/zabbix-setup/validate.py
docker compose -f test/labs/zabbix-setup/compose.yaml down -v
```

`setup.php` lets the guest user (whom an anonymous visitor is, as far as
the front end knows) through only at the wizard's last step, and reads
the step from the session, which Zabbix 5.4 keeps in a client-side cookie
(`zbx_session`, base64 JSON). A cookie of `{"step":6}`, with no session
ID and no signature, is taken: 5.4.8 then serves the wizard's database
connection form (it rewrites the front end's configuration); 5.4.9 shows
only the finished install's last step. Without the cookie both answer
"You are not logged in". The check submits nothing.

MySQL 8 needs `--innodb-strict-mode=0` for Zabbix 5.4's schema (a table's
row is otherwise too large), and must not create the database itself: the
server only creates the schema in a database it creates.
