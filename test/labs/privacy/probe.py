#!/usr/bin/env python3
"""Scans the privacy lab with privacy.leaks and compares the findings with
expected.json: the whole site (crawled from its home page), and each safe
twin and each page behind a cookie banner on its own (so it is certainly
visited). Needs Chrome or Chromium.

    python3 probe.py [yawast] [--out DIR] [--write-expected]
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
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SITE = "http://127.0.0.1:8890/"
SAFE = ["signup", "reset?token=Yw0123456789abcdefghij", "account", "checkout", "intake", "login", "newsletter"]
CONSENT = ["cookieconsent", "klaro", "vanilla", "refuse"]


def ready(url):
    for _ in range(120):
        try:
            with urllib.request.urlopen(url, timeout=10):  # noqa: S310 - the lab
                return True
        except urllib.error.HTTPError:
            return True
        except Exception:  # noqa: BLE001 - not up yet
            time.sleep(2)
    return False


def scan(yawast, url, checks, out):
    subprocess.run([yawast, "scan", url, "--checks", checks, "--format", "json", "-o", out], check=False, capture_output=True)
    with open(out) as f:
        report = json.load(f)
    rows = []
    for f in report.get("findings", []):
        if not f["rule_id"].startswith("privacy."):
            continue
        d = f["evidence"]["data"]
        path = urllib.parse.urlsplit(f["location"]["url"]).path
        held = " (held)" if d.get("held") else ""
        rows.append(f'{f["rule_id"]}: {path} {d["field"]} -> {d["vendor"]}, {d["where"]}{held}')
    for o in report.get("observations", []):
        if o["kind"] == "privacy.hashed-identifier":
            rows.append(f'hashed: {o["data"]["field"]} -> {o["subject"]}')
        if o["kind"] == "privacy.consent":
            rows += [f"cookie banner: {i}" for i in o["items"]]
    notes = [n for c in report.get("checks", []) for n in c.get("notes", []) if "Chrome" in n]
    return sorted(rows), notes


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--out", default="")
    ap.add_argument("--write-expected", action="store_true")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    if not ready(SITE) or not ready("http://127.0.0.1:8891/"):
        sys.exit("the lab isn't ready (docker compose up -d --build)")
    out_dir = args.out or tempfile.mkdtemp(prefix="privacy-lab-")
    os.makedirs(out_dir, exist_ok=True)
    got = {}
    got["site"], notes = scan(args.yawast, SITE, "recon.root,discovery.crawl,privacy.leaks", os.path.join(out_dir, "site.json"))
    if notes:
        sys.exit("; ".join(notes))
    for p in SAFE:
        name = "safe/" + p.split("?")[0]
        got[name], _ = scan(args.yawast, SITE + "safe/" + p, "recon.root,privacy.leaks", os.path.join(out_dir, name.replace("/", "_") + ".json"))
    for p in CONSENT:
        got["consent/" + p], _ = scan(args.yawast, SITE + "consent/" + p, "recon.root,privacy.leaks", os.path.join(out_dir, "consent_" + p + ".json"))
    path = os.path.join(HERE, "expected.json")
    expected = {}
    if os.path.exists(path) and not args.write_expected:
        with open(path) as f:
            expected = json.load(f)
    mismatches = []
    for name, rows in got.items():
        want = expected.get(name)
        print(f"{name}:" + ("" if rows else " -"))
        for r in rows:
            print(("  " if want is None or r in want else "  ⚠ unexpected: ") + r)
            if want is not None and r not in want:
                mismatches.append(f"{name}: unexpected {r}")
        for r in want or []:
            if r not in rows:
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
