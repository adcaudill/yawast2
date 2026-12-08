#!/usr/bin/env python3
"""Scans each service in the LDAP lab and compares the findings with
expected.json.

    python3 probe.py [yawast] [--out DIR] [--write-expected]

Our apps are crawled from their home pages; the JSON APIs (ours and
Moonraker's sign-in) are given an OpenAPI description (openapi/), as nothing
on a page leads to them. Moonraker is scanned knowing no account, and with
--username alice. Thunderdome is scanned signed in (--login-user, through
the headless browser: Chrome or Chromium is needed), as its sign-in gives
nothing away to anyone without an account's password.
"""
import argparse
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
OPENAPI = os.path.join(HERE, "openapi")
INJECT = "recon.root,discovery.crawl,discovery.openapi,inject.ldap"
SIGNIN = "recon.root,auth.login,auth.sessions,auth.ldap-login"
THUNDERDOME = ["--login-user", "alice@example.org", "--login-password", "alice-pass", "--login-check-url", "/api/battles"]

SCANS = {  # name: (url, checks, extra arguments)
    "php": ("http://127.0.0.1:8870/", INJECT, []),
    "python": ("http://127.0.0.1:8871/", INJECT, ["--openapi", os.path.join(OPENAPI, "python.yaml")]),
    "java": ("http://127.0.0.1:8872/", INJECT, []),
    "node": ("http://127.0.0.1:8873/", INJECT, []),
    "go": ("http://127.0.0.1:8874/", INJECT, []),
    "dotnet": ("http://127.0.0.1:8875/", INJECT, []),
    "moonraker-093": ("http://127.0.0.1:8880/", INJECT, ["--openapi", os.path.join(OPENAPI, "moonraker.yaml")]),
    "moonraker-093 (--username alice)": ("http://127.0.0.1:8880/", INJECT,
                                         ["--openapi", os.path.join(OPENAPI, "moonraker.yaml"), "--username", "alice"]),
    "moonraker-0100": ("http://127.0.0.1:8881/", INJECT, ["--openapi", os.path.join(OPENAPI, "moonraker.yaml")]),
    "thunderdome-1162 (signed in)": ("http://127.0.0.1:8882/", SIGNIN, THUNDERDOME),
    "thunderdome-1163 (signed in)": ("http://127.0.0.1:8883/", SIGNIN, THUNDERDOME),
}


def ready(url):
    for _ in range(120):
        try:
            with urllib.request.urlopen(url, timeout=10):  # noqa: S310 - the lab
                return True
        except urllib.error.HTTPError:
            return True
        except Exception:  # noqa: BLE001 - not up yet
            time.sleep(3)
    return False


def scan(yawast, name, out_dir):
    url, checks, extra = SCANS[name]
    out = os.path.join(out_dir, "".join(c if c.isalnum() or c in "-." else "_" for c in name) + ".json")
    subprocess.run([yawast, "scan", url, "--level", "intrusive", "--checks", checks, "--format", "json", "-o", out, *extra],
                   check=False, capture_output=True)
    with open(out) as f:
        report = json.load(f)
    rows = []
    for f in report.get("findings", []):
        if f["rule_id"] != "inject.ldap":
            continue
        loc = f["location"]
        path = urllib.parse.urlsplit(loc["url"]).path
        rows.append(f'{f["confidence"]}: {loc.get("method", "GET")} {path} {loc.get("parameter", "")}: {f["evidence"]["data"]["technique"]}')
    return name, sorted(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--out", default="")
    ap.add_argument("--write-expected", action="store_true")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    for name, (url, _, _) in SCANS.items():
        if not ready(url):
            sys.exit(f"{name} isn't ready (docker compose up -d --build)")
    out_dir = args.out or tempfile.mkdtemp(prefix="ldap-lab-")
    os.makedirs(out_dir, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        got = dict(pool.map(lambda n: scan(args.yawast, n, out_dir), SCANS))
    path = os.path.join(HERE, "expected.json")
    expected = {}
    if os.path.exists(path) and not args.write_expected:
        with open(path) as f:
            expected = json.load(f)
    mismatches = []
    for name in SCANS:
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
