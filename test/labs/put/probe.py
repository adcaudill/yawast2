#!/usr/bin/env python3
"""Scans each server in the lab with http.put (--level intrusive) and
compares the writable directories it reports with expected.json, then
checks that no test file was left on the writable ones.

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
COMPOSE = ["docker", "compose", "-f", os.path.join(HERE, "compose.yaml")]
SERVICES = {"nginx-dav": 8911, "nginx-dav-auth": 8912, "apache-dav": 8913, "apache-dav-auth": 8914,
            "nginx-default": 8915, "apache-default": 8916, "fake-created": 8917, "fake-echo": 8918,
            "tomcat-writable": 8919, "tomcat-default": 8910}
# Where each writable server's files land, to look for leftovers.
DIRS = {"nginx-dav": "/usr/share/nginx/html", "apache-dav": "/usr/local/apache2/htdocs",
        "tomcat-writable": "/usr/local/tomcat/webapps/ROOT"}


def ready(port):
    for _ in range(100):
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
                    "recon.root,discovery.crawl,http.put", "--level", "intrusive", "--format", "json", "-o", out],
                   check=False, capture_output=True)
    with open(out) as f:
        report = json.load(f)
    dirs = sorted("/" + f["location"]["url"].split("/", 3)[3] for f in report.get("findings", [])
                  if f["rule_id"] == "http.methods.put-writable")
    left = "-"
    if name in DIRS:
        found = subprocess.run(COMPOSE + ["exec", "-T", name, "find", DIRS[name], "-name", "yawast-*"],
                               capture_output=True, text=True, check=False).stdout.split()
        left = ", ".join(found) or "-"
    return name, {"writable": ", ".join(dirs) or "-", "files left": left}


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
    out_dir = args.out or tempfile.mkdtemp(prefix="put-lab-")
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
        for row, cell in got[s].items():
            want = expected.get(s, {}).get(row)
            mark = ""
            if want is not None and cell != want:
                mark = f"  ⚠ expected {want}"
                mismatches.append(f"{s} {row}: got {cell}, expected {want}")
            print(f"{s:16} {row:11} {cell}{mark}")
    print(f"\nreports in {out_dir}")
    if args.write_expected:
        with open(path, "w") as f:
            json.dump({s: got[s] for s in SERVICES}, f, indent=1)
            f.write("\n")
        print(f"wrote {path}")
    for m in mismatches:
        print("UNEXPECTED: " + m)
    sys.exit(1 if mismatches else 0)


if __name__ == "__main__":
    main()
