#!/usr/bin/env python3
"""Scans each application in the password policy lab with
auth.password-policy (--level intrusive: registration forms are sent to
the server, spoiled so no account can be made), compares the findings with
expected.json, and then lists every application's accounts, which must be
only the ones the lab made. Needs Chrome or Chromium.

    python3 probe.py [yawast] [--out DIR] [--write-expected]

Joomla and Moodle need registration turned on first (see README.md).
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SCANS = {  # name: (url, extra arguments)
    "gitea-default": ("http://127.0.0.1:8900/user/sign_up", []),
    "gitea-complex": ("http://127.0.0.1:8901/user/sign_up", []),
    "gitea-complex (--username labadmin)": ("http://127.0.0.1:8901/user/sign_up", ["--username", "labadmin"]),
    "keycloak-default": ("http://127.0.0.1:8902/realms/default/account/", []),
    "keycloak-strict": ("http://127.0.0.1:8902/realms/strict/account/", []),
    # "admin" exists in Keycloak's master realm, not in "strict": the
    # address that isn't one still keeps the account from being made.
    "keycloak-strict (--username admin)": ("http://127.0.0.1:8902/realms/strict/account/", ["--username", "admin"]),
    "django": ("http://127.0.0.1:8903/accounts/signup/", []),
    "devise": ("http://127.0.0.1:8904/users/sign_up", []),
    "joomla": ("http://127.0.0.1:8905/index.php/component/users/registration", []),
    "moodle": ("http://127.0.0.1:8906/login/signup.php", []),
}
# The accounts each application should have: the lab's own.
ACCOUNTS = {
    "gitea-default": (["gitea-default", "sh", "-c", "su git -c 'gitea admin user list' | tail -n +2 | awk '{print $2}'"], ["labadmin"]),
    "gitea-complex": (["gitea-complex", "sh", "-c", "su git -c 'gitea admin user list' | tail -n +2 | awk '{print $2}'"], ["labadmin"]),
    "keycloak": (["keycloak", "sh", "-c", "/opt/keycloak/bin/kcadm.sh config credentials --server http://localhost:8080 --realm master "
                  "--user admin --password admin-lab-password >/dev/null 2>&1; for r in default strict; do "
                  "/opt/keycloak/bin/kcadm.sh get users -r $r --fields username --format csv --noquotes; done"], []),
    "django": (["django", "python", "manage.py", "shell", "-c",
                "from django.contrib.auth.models import User; print('\\n'.join(User.objects.values_list('username', flat=True)))"], ["admin"]),
    "devise": (["devise", "bin/rails", "runner", "puts User.pluck(:email)"], ["admin@example.org"]),
    "joomla": (["joomla-db", "mariadb", "-ujoomla", "-plab-joomla", "joomla", "-N", "-e", "SELECT username FROM joom_users"], ["labadmin"]),
    "moodle": (["moodle-db", "mariadb", "-umoodle", "moodle", "-N", "-e", "SELECT username FROM mdl_user WHERE deleted = 0"], ["guest", "labadmin"]),
}


def ready(url):
    for _ in range(60):
        try:
            with urllib.request.urlopen(url, timeout=10):  # noqa: S310 - the lab
                return True
        except urllib.error.HTTPError:
            return True
        except Exception:  # noqa: BLE001 - not up yet
            time.sleep(5)
    return False


def scan(yawast, name, out_dir):
    url, extra = SCANS[name]
    out = os.path.join(out_dir, "".join(c if c.isalnum() or c in "-." else "_" for c in name) + ".json")
    subprocess.run([yawast, "scan", url, "--level", "intrusive", "--checks", "recon.root,auth.password-policy",
                    "--format", "json", "-o", out, *extra], check=False, capture_output=True)
    with open(out) as f:
        report = json.load(f)
    rows = []
    for f in report.get("findings", []):
        if f["rule_id"].startswith("auth.password-policy."):
            d = f["evidence"]["data"]
            rows.append(f'{f["rule_id"].rsplit(".", 1)[1]}: {d["shown"]} (by {d.get("enforced_by") or d.get("taken_by", "")})')
    notes = [n for c in report.get("checks", []) for n in c.get("notes", []) if c["id"] == "auth.password-policy"]
    return sorted(rows), notes


def accounts():
    problems = []
    for name, (cmd, want) in ACCOUNTS.items():
        r = subprocess.run(["docker", "compose", "exec", "-T", *cmd], cwd=HERE, capture_output=True, text=True, check=False)
        got = sorted(line.strip() for line in r.stdout.splitlines() if line.strip() and not line.startswith("username") and "imported" not in line)
        print(f"  {name}: {got}")
        if got != sorted(want):
            problems.append(f"{name} has accounts {got}, want {sorted(want)}")
    return problems


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--out", default="")
    ap.add_argument("--write-expected", action="store_true")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    for name, (url, _) in SCANS.items():
        if not ready(url):
            sys.exit(f"{name} isn't ready (docker compose up -d, then turn on Joomla's and Moodle's registration)")
    out_dir = args.out or tempfile.mkdtemp(prefix="password-policy-lab-")
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(HERE, "expected.json")
    expected = {}
    if os.path.exists(path) and not args.write_expected:
        with open(path) as f:
            expected = json.load(f)
    got, mismatches = {}, []
    for name in SCANS:
        got[name], notes = scan(args.yawast, name, out_dir)
        want = expected.get(name)
        print(f"{name}:" + ("" if got[name] else " -"))
        for r in got[name]:
            print(("  " if want is None or r in want else "  ⚠ unexpected: ") + r)
            if want is not None and r not in want:
                mismatches.append(f"{name}: unexpected {r}")
        for r in want or []:
            if r not in got[name]:
                print("  ⚠ missing: " + r)
                mismatches.append(f"{name}: missing {r}")
        for n in notes:
            print("  note: " + n)
    print("\naccounts afterwards:")
    mismatches += accounts()
    print(f"\nreports in {out_dir}")
    if args.write_expected:
        with open(path, "w") as f:
            json.dump(got, f, indent=1)
            f.write("\n")
        print(f"wrote {path}")
    for m in mismatches:
        print("UNEXPECTED: " + m)
    sys.exit(1 if mismatches else 0)


if __name__ == "__main__":
    main()
