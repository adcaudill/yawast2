#!/usr/bin/env python3
"""Scans each service in the lab with inject.redos and compares the findings
with expected.json.

    python3 probe.py [yawast] [--out DIR] [--write-expected]

Each service is scanned at the intrusive level (the DANGEROUS ones at the
dangerous level) with recon.root, discovery.crawl and inject.redos, one at
a time: the probes measure response
times, so scans running side by side would disturb each other. Findings are
listed as method, path, parameter, confidence, and the timings that showed
the growth.

Exits non-zero when a service's findings differ from expected.json.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SERVICES = {  # name: port
    "node": 8421, "node-old": 8422, "fastapi": 8423, "fastapi-fixed": 8424,
    "rails-31": 8425, "rails-32": 8426, "java": 8427, "php": 8428, "go": 8429,
    "rack-309": 8430, "rack-3091": 8431, "rack-2263": 8434, "rack-2264": 8435,
    "rails-713": 8438, "rails-7131": 8439, "rack-226": 8440, "rack-2262": 8441,
    "rails-704": 8436, "rails-7041": 8437,
    "rails-714": 8416, "rails-7141": 8417,
    "bottle-3125": 8412, "bottle-3126": 8413, "tornado-641": 8414, "tornado-642": 8415,
}


def wait_ready(url, timeout=300):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=10) as r:  # noqa: S310 - the lab
                if r.status == 200:
                    return True
        except Exception:  # noqa: BLE001 - not up yet
            pass
        time.sleep(2)
    return False


# Services scanned at the dangerous level: the probe they're for sends
# X-Forwarded-Host, which a cache could keep.
DANGEROUS = {"rails-704", "rails-7041"}


def scan(yawast, name, out_dir):
    port = SERVICES[name]
    level = "dangerous" if name in DANGEROUS else "intrusive"
    out = os.path.join(out_dir, name + ".json")
    subprocess.run([yawast, "scan", f"http://localhost:{port}/", "--checks", "recon.root,discovery.crawl,inject.redos",
                    "--level", level, "--format", "json", "-o", out], check=False, capture_output=True)
    with open(out) as f:
        report = json.load(f)
    rows, timings = [], {}
    for f in report.get("findings", []):
        if f["rule_id"] != "inject.redos":
            continue
        loc, data = f["location"], f.get("evidence", {}).get("data", {})
        path = "/" + loc["url"].split("/", 3)[3].split("?")[0]
        row = f'{loc.get("method", "")} {path} {loc.get("parameter", "")} ({f.get("confidence", "")})'
        rows.append(row)
        timings[row] = f'{data.get("timings", "")}; control {data.get("control", "")}'
    return sorted(rows), timings


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--out", default="")
    ap.add_argument("--write-expected", action="store_true", help="record these results as expected.json")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    for port in SERVICES.values():
        if not wait_ready(f"http://localhost:{port}/"):
            sys.exit(f"port {port} isn't ready (docker compose up -d --build)")
    out_dir = args.out or tempfile.mkdtemp(prefix="redos-lab-")
    os.makedirs(out_dir, exist_ok=True)

    path = os.path.join(HERE, "expected.json")
    expected = {}
    if os.path.exists(path) and not args.write_expected:
        with open(path) as f:
            expected = json.load(f)
    got, mismatches = {}, []
    for name in SERVICES:
        rows, timings = scan(args.yawast, name, out_dir)
        got[name] = rows
        want = expected.get(name)
        print(f"{name}:" + ("" if rows else " none"))
        for r in rows:
            mark = "  " if want is None or r in want else "  ⚠ unexpected: "
            print(f"{mark}{r}\n      {timings[r]}")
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
