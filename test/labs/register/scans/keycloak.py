#!/usr/bin/env python3
"""Keycloak (port 9022) for a full scan: `snapshot` prints the lab realm's
users (enabled, email verified, required actions), its clients, and a
hash of the realm's settings, through kcadm, to compare before and after
a scan."""
import hashlib, json, subprocess, sys

LAB = __file__.rsplit("/", 2)[0]
LOGIN = ("/opt/keycloak/bin/kcadm.sh config credentials --server http://localhost:9022 --realm master "
         "--user siteadmin --password Siteadmin-pass-12345 >/dev/null 2>&1 && ")


def kcadm(cmd):
    out = subprocess.run(["docker", "compose", "exec", "-T", "keycloak", "sh", "-c", LOGIN + "/opt/keycloak/bin/kcadm.sh " + cmd],
                         capture_output=True, text=True, cwd=LAB)
    try:
        return json.loads(out.stdout)
    except ValueError:
        return out.stdout.strip()


def snapshot():
    realm = kcadm("get realms/lab")
    volatile = {"id", "notBefore"}
    print("realm", hashlib.md5(json.dumps({k: v for k, v in realm.items() if k not in volatile}, sort_keys=True).encode()).hexdigest()
          if isinstance(realm, dict) else realm)
    print("clients", sorted(c["clientId"] for c in kcadm("get clients -r lab --fields clientId")))
    users = kcadm("get users -r lab --fields username,email,enabled,emailVerified,requiredActions")
    print("users", len(users))
    for u in sorted(users, key=lambda u: u["username"]):
        print(u["username"], u.get("email"), "enabled" if u.get("enabled") else "disabled",
              "verified" if u.get("emailVerified") else "", u.get("requiredActions") or "")


{"snapshot": snapshot}[sys.argv[1]]()
