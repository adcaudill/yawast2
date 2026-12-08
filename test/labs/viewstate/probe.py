#!/usr/bin/env python3
"""Scans each service in the lab with http.viewstate and compares the
findings with expected.json.

    python3 probe.py [yawast] [--out DIR] [--write-expected]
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
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SERVICES = {"aspnet-nomac": 8920, "aspnet-mac": 8921, "aspnet-encrypted": 8922, "myfaces-client-plain": 8923,
            "myfaces-client": 8924, "myfaces-server": 8925, "mojarra22-client": 8926, "mojarra21-client": 8927}


def url(name):
    return f"http://127.0.0.1:{SERVICES[name]}/" + ("Default.aspx" if name.startswith("aspnet") else "")


def ready(name):
    for _ in range(90):
        try:
            with urllib.request.urlopen(url(name), timeout=10):  # noqa: S310 - the lab
                return True
        except urllib.error.HTTPError:
            return True
        except Exception:  # noqa: BLE001 - not up yet
            time.sleep(2)
    return False


def scan(yawast, name, out_dir):
    out = os.path.join(out_dir, name + ".json")
    subprocess.run([yawast, "scan", url(name), "--checks", "recon.root,discovery.crawl,http.viewstate",
                    "--format", "json", "-o", out], check=False, capture_output=True)
    with open(out) as f:
        report = json.load(f)
    got = [f'{f["rule_id"]} ({f["confidence"]})' for f in report.get("findings", [])
           if f["rule_id"].startswith("http.viewstate.")]
    return name, ", ".join(sorted(got)) or "-"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--out", default="")
    ap.add_argument("--write-expected", action="store_true")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    for s in SERVICES:
        if not ready(s):
            sys.exit(f"{s} isn't ready (docker compose up -d --build)")
    out_dir = args.out or tempfile.mkdtemp(prefix="viewstate-lab-")
    os.makedirs(out_dir, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        got = dict(pool.map(lambda s: scan(args.yawast, s, out_dir), SERVICES))
    path = os.path.join(HERE, "expected.json")
    expected = {}
    if os.path.exists(path) and not args.write_expected:
        with open(path) as f:
            expected = json.load(f)
    mismatches = []
    for s in SERVICES:
        want = expected.get(s)
        mark = ""
        if want is not None and got[s] != want:
            mark = f"  ⚠ expected {want}"
            mismatches.append(f"{s}: got {got[s]}, expected {want}")
        print(f"{s:21} {got[s]}{mark}")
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
