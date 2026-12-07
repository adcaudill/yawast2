#!/usr/bin/env python3
"""Scans the wp2shell lab's sites with yawast (apps.wordpress.wp2shell,
after the crawl and apps.wordpress) and reports, for each, the verdict and
whether the scan caused a PHP fatal error, compared with expected.json.

    python3 probe.py [yawast] [--only wp701,wp683] [--out DIR] [--write-expected]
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
import urllib.request

SITES = {"wp701": 8991, "wp701-plain": 8992, "wp694": 8993, "wp702": 8994, "wp695": 8995, "wp683": 8996,
         "wp701-hidden": 8997, "wp683-hidden": 8998, "wp701-empty": 8999}
HERE = os.path.dirname(os.path.abspath(__file__))
COMPOSE = ["docker", "compose", "-f", os.path.join(HERE, "compose.yaml")]


def ready(port):
    for _ in range(100):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/wp-login.php", timeout=10) as r:
                if r.status == 200:
                    return True
        except Exception:  # noqa: BLE001 - not up yet
            pass
        time.sleep(3)
    return False


def fatals(site):
    out = subprocess.run(COMPOSE + ["logs", "--no-log-prefix", site], capture_output=True, text=True, check=False).stdout
    return out.count("PHP Fatal error")


def scan(yawast, site, out_dir):
    out = os.path.join(out_dir, f"{site}.json")
    before = fatals(site)
    subprocess.run([yawast, "scan", f"http://127.0.0.1:{SITES[site]}/", "--checks",
                    "recon.root,discovery.crawl,apps.wordpress,apps.wordpress.wp2shell", "--format", "json", "-o", out],
                   check=False, capture_output=True)
    with open(out) as f:
        report = json.load(f)
    fs = [f for f in report.get("findings", []) if f["rule_id"] == "app.wordpress.cve-2026-63030"]
    notes = [n for c in report.get("checks", []) if c["id"] == "apps.wordpress.wp2shell" for n in (c.get("notes") or [])]
    row = {"verdict": "-", "endpoint": "-", "sql injection": "-", "note": "; ".join(notes) or "-"}
    if fs:
        d = fs[0]["evidence"]["data"]
        row["verdict"] = fs[0]["confidence"]
        row["endpoint"] = d["batch_endpoint"].split(f":{SITES[site]}", 1)[1]
        row["sql injection"] = "confirmed" if d["sql_injection"].startswith("author_exclude reached SQL") else "not confirmed"
    row["fatal errors caused"] = str(fatals(site) - before)
    return site, row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--only", default="")
    ap.add_argument("--out", default="")
    ap.add_argument("--write-expected", action="store_true")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    sites = [s for s in SITES if not args.only or s in args.only.split(",")]
    for s in sites:
        if not ready(SITES[s]):
            sys.exit(f"{s} isn't ready (docker compose up -d, then wait for the setup service)")
    out_dir = args.out or tempfile.mkdtemp(prefix="wp2shell-lab-")
    os.makedirs(out_dir, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(len(sites)) as pool:
        results = dict(pool.map(lambda s: scan(args.yawast, s, out_dir), sites))
    path = os.path.join(HERE, "expected.json")
    expected = {}
    if os.path.exists(path) and not args.write_expected:
        with open(path) as f:
            expected = json.load(f)
    cols = ["verdict", "sql injection", "endpoint", "fatal errors caused"]
    print("| site | " + " | ".join(cols) + " |\n|---|" + "---|" * len(cols))
    mismatches = []
    for s in sites:
        cells = []
        for c in cols + ["note"]:
            got, want = results[s][c], expected.get(s, {}).get(c)
            if want is not None and got != want:
                mismatches.append(f"{s} {c}: got {got!r}, expected {want!r}")
                got += " ⚠"
            if c != "note":
                cells.append(got)
        print(f"| {s} | " + " | ".join(cells) + " |")
    for s in sites:
        if results[s]["note"] != "-":
            print(f"\n{s}: {results[s]['note']}")
    print(f"\nreports in {out_dir}")
    if args.write_expected:
        with open(path, "w") as f:
            json.dump(results, f, indent=1)
        print(f"wrote {path}")
    for m in mismatches:
        print("UNEXPECTED: " + m)
    sys.exit(1 if mismatches else 0)


if __name__ == "__main__":
    main()
