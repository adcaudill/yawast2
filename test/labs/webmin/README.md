# Webmin lab

Webmin (HTTPS on 10000, password changes allowed: `passwd_mode=2`) for
`apps.webmin` (CVE-2019-15107): releases 1.882 to 1.921 carry a backdoor
that runs `password_change.cgi`'s `old=` as a shell command.

| Port | Webmin | Expected |
|---|---|---|
| 10011 | 1.910 (vulhub's image) | `app.webmin.cve-2019-15107` |
| 10012 | 1.930 (1.930's package over vulhub's image; `fixed/`) | nothing: its version (`Server: MiniServ/1.930`) rules the probe out |

```sh
docker compose -f test/labs/webmin/compose.yaml up -d --build
python3 test/labs/webmin/validate.py
docker compose -f test/labs/webmin/compose.yaml down
```

The check posts `old=yawast|echo <marker>$((a*b))` for a user that
doesn't exist: the marker and the product in the page mean the command
ran. No password changes.

The generic `inject.cmdi` finds it too (certain, at `--level intrusive`)
given the form as Webmin posts it: `password_change.cgi` with
`user=labnobody&pam=&expired=2&old=test&new1=test2&new2=test2`, its
Referer and cookies. The user must not exist: for a real one, Webmin
checks the password instead. `validate.py` runs both.
