#!/usr/bin/env python3
"""Scans each cache in the lab with http.cache-deception and compares what
yawast reported (each finding's page, technique, and URL shape, with the
random name as *) with expected.json.

    python3 probe.py [yawast] [--out DIR] [--write-expected]
"""
import argparse
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SERVICES = {"nginx-spring": 8541, "nginx-spring-static": 8542, "nginx-php": 8543, "nginx-rails": 8544,
            "varnish-flask": 8545, "nginx-spring-safe": 8546, "varnish-php": 8547,
            "varnish-php-static": 8548}


def ready(port):
    for _ in range(90):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5):  # noqa: S310 - the lab
                return True
        except urllib.error.HTTPError:
            return True
        except Exception:  # noqa: BLE001 - not up yet
            time.sleep(2)
    return False


def scan(yawast, name, out_dir):
    out = os.path.join(out_dir, name + ".json")
    subprocess.run([yawast, "scan", f"http://127.0.0.1:{SERVICES[name]}/", "--checks",
                    "recon.root,discovery.crawl,http.cache-deception", "--format", "json", "-o", out],
                   check=False, capture_output=True)
    with open(out) as f:
        report = json.load(f)
    got = {}
    for f in report.get("findings", []):
        if f["rule_id"] == "http.cache-deception":
            page = urllib.parse.urlsplit(f["location"]["url"]).path
            shape = re.sub(r"yw[a-z]{8}", "*", f["evidence"]["payload"])
            shape = re.sub(r"ywcb=[A-Za-z0-9]+", "ywcb=*", shape)
            got[page] = f'{shape} ({f["evidence"]["data"]["technique"]})'
    return name, dict(sorted(got.items()))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--out", default="")
    ap.add_argument("--write-expected", action="store_true")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    for s, port in SERVICES.items():
        if not ready(port):
            sys.exit(f"{s} isn't ready (docker compose up -d --build)")
    out_dir = args.out or tempfile.mkdtemp(prefix="cache-deception-lab-")
    os.makedirs(out_dir, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(5) as pool:
        got = dict(pool.map(lambda s: scan(args.yawast, s, out_dir), SERVICES))
    path = os.path.join(HERE, "expected.json")
    expected = {}
    if os.path.exists(path) and not args.write_expected:
        with open(path) as f:
            expected = json.load(f)
    mismatches = []
    for s in SERVICES:
        print(s)
        want = expected.get(s)
        for ws, verdict in got[s].items():
            mark = ""
            if want is not None and want.get(ws) != verdict:
                mark = f"  ⚠ expected {want.get(ws)}"
                mismatches.append(f"{s} {ws}: got {verdict}, expected {want.get(ws)}")
            print(f"  {ws:18} {verdict}{mark}")
        for ws in (want or {}):
            if ws not in got[s]:
                mismatches.append(f"{s} {ws}: not reported, expected {want[ws]}")
                print(f"  {ws:18} -  ⚠ expected {want[ws]}")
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
