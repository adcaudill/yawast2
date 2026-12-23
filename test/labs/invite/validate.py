#!/usr/bin/env python3
"""Has yawast register two accounts by invitation on each app, and says
which signed in.

    ./validate.py [--yawast PATH] [--register] [APP ...]

Without --register, the apps of this lab; with it, the register lab's
(../register, set up by its setup.sh), whose administrators make users too.
Fails if any app gives fewer than two accounts.
"""
import argparse
import json
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

PASSWORD = "Siteadmin-pass-12345"
# Each app: its URL, who invites, then what differs (the password, the
# sign-in page, the invite settings, the inbox's address).
INVITE = {
    "ghost": ("http://127.0.0.1:9041/ghost/", "siteadmin@lab.test", {}),
    "grafana": ("http://127.0.0.1:9042/", "siteadmin", {}),
    "grafana-invite": ("http://127.0.0.1:9042/", "siteadmin", {"invite": {"url": "/org/users/invite", "role": "Viewer"}}),
    "metabase": ("http://127.0.0.1:9043/", "siteadmin@lab.test", {}),
    "directus": ("http://127.0.0.1:9044/admin/", "siteadmin@example.com", {"address": "scan@example.com"}),
    "n8n": ("http://127.0.0.1:9045/", "admin@vulhub.org", {"password": "Vulhub123"}),
    "mealie": ("http://127.0.0.1:9046/", "siteadmin@lab.test", {}),
}
REGISTER = {
    "gitea": ("http://127.0.0.1:8998/", "siteadmin", {}),
    "bookstack": ("http://127.0.0.1:9016/", "siteadmin@lab.test", {}),
    "redmine": ("http://127.0.0.1:9017/", "admin", {}),
    "wordpress": ("http://127.0.0.1:9018/", "siteadmin", {}),
    "joomla": ("http://127.0.0.1:9019/", "siteadmin", {"login": "/administrator/"}),
    "mattermost": ("http://127.0.0.1:9023/", "siteadmin", {}),
    "wikijs": ("http://127.0.0.1:9024/", "siteadmin@lab.test", {}),
    "nextcloud": ("http://127.0.0.1:9025/", "siteadmin", {}),
    "openproject": ("http://127.0.0.1:9026/", "admin", {}),
    "paperless": ("http://127.0.0.1:9027/", "siteadmin", {}),
    "flarum": ("http://127.0.0.1:9028/", "siteadmin", {}),
}


def scan(app, yawast, apps, port, out):
    url, user, more = apps[app]
    form = {"user": user, "password": more.get("password", PASSWORD)}
    if "login" in more:
        form["url"] = more["login"]
    config = {"target": url, "auth": {
        "accounts": [{"name": "admin", "role": "admin", "form": form}],
        "inbox": {"address": more.get("address", "scan@lab.test"), "pop3": {"host": "127.0.0.1", "port": port, "user": "scan",
                  "password": "Scan-mail-12345", "tls": "none"}},
        "register": {"count": 2, "invite": more.get("invite", True)}}}
    c, o = out / (app + ".yaml"), out / (app + ".json")
    c.write_text(json.dumps(config))  # JSON is YAML
    p = subprocess.run([yawast, "scan", "--config", str(c), "--checks", "auth.login", "--format", "json", "-o", str(o), "--debug"],
                       capture_output=True, text=True, timeout=900)
    (out / (app + ".log")).write_text(p.stdout + p.stderr)
    notes = [l.split('msg="', 1)[1] for l in p.stderr.splitlines() if 'msg="regist' in l]
    return app, any(n.startswith("registered 2 ") for n in notes), notes


ap = argparse.ArgumentParser()
ap.add_argument("--yawast", default="yawast")
ap.add_argument("--register", action="store_true")
ap.add_argument("apps", nargs="*")
a = ap.parse_args()
apps, port = (REGISTER, 1110) if a.register else (INVITE, 1111)
out = Path(tempfile.mkdtemp(prefix="invite-"))
failed = 0
with ThreadPoolExecutor(3) as ex:
    for app, ok, notes in ex.map(lambda x: scan(x, a.yawast, apps, port, out), a.apps or list(apps)):
        print(("ok    " if ok else "FAIL  ") + app)
        for n in notes if not ok else []:
            print("        " + n[:400])
        failed += not ok
        sys.stdout.flush()
print("logs:", out)
sys.exit(failed > 0)
