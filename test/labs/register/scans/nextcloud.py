#!/usr/bin/env python3
"""Nextcloud (port 9025) for a full scan: `seed` uploads two files and
makes a folder as siteadmin (WebDAV); `snapshot` prints users, groups,
apps enabled, a hash of the system configuration, and siteadmin's files,
through occ, to compare before and after a scan."""
import base64, hashlib, json, subprocess, sys, urllib.request

BASE = "http://127.0.0.1:9025"
LAB = __file__.rsplit("/", 2)[0]
AUTH = "Basic " + base64.b64encode(b"siteadmin:Siteadmin-pass-12345").decode()


def occ(*args):
    out = subprocess.run(["docker", "compose", "exec", "-T", "-u", "www-data", "nextcloud", "php", "occ", *args, "--output=json"],
                         capture_output=True, text=True, cwd=LAB)
    try:
        return json.loads(out.stdout)
    except ValueError:
        return out.stdout.strip()


def dav(method, path, body=None):
    req = urllib.request.Request(BASE + "/remote.php/dav/files/siteadmin/" + path, method=method, data=body,
                                 headers={"Authorization": AUTH, "OCS-APIRequest": "true"})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def seed():
    print("folder", dav("MKCOL", "Projects"))
    print("file", dav("PUT", "Projects/plan.txt", b"Quarterly plan: lab data.\n"))
    print("file", dav("PUT", "notes.md", b"# Notes\nLab notes.\n"))


def snapshot():
    users = occ("user:list")
    print("users", len(users))
    print("groups", json.dumps(occ("group:list"), sort_keys=True))
    apps = occ("app:list")
    print("apps enabled", len(apps.get("enabled", {})) if isinstance(apps, dict) else apps)
    print("config", hashlib.md5(json.dumps(occ("config:list", "system"), sort_keys=True).encode()).hexdigest())
    files = subprocess.run(["docker", "compose", "exec", "-T", "nextcloud", "sh", "-c",
                            "cd /var/www/html/data/siteadmin/files && find . -type f | sort"],
                           capture_output=True, text=True, cwd=LAB).stdout.splitlines()
    print("siteadmin files", len(files))
    for f in files:
        print("  ", f)
    for uid, name in sorted(users.items()):
        print(uid, name)


{"seed": seed, "snapshot": snapshot}[sys.argv[1]]()
