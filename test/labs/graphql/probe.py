#!/usr/bin/env python3
"""Scans each GraphQL server in the lab with http.graphql and compares the
findings with expected.json.

    python3 probe.py [yawast] [--out DIR] [--write-expected]

Each service is scanned with recon.root, discovery.crawl, and http.graphql;
findings are listed as rule, path, and confidence, with what they found
(the IDE, the suggested names, the request forms a mutation ran from).

Exits non-zero when a service's findings differ from expected.json.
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

HERE = os.path.dirname(os.path.abspath(__file__))
SERVICES = {  # name: port
    "apollo": 8441, "apollo-hardened": 8442, "apollo-dev": 8443, "yoga": 8444, "yoga-csrf": 8448,
    "express-graphql": 8445, "django": 8446, "django-protected": 8449, "strawberry": 8447,
}
DETAIL = {"http.graphql.ide": "ide", "http.graphql.suggestions": "suggested", "http.graphql.csrf": "accepted"}


def wait_ready(port, timeout=300):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"http://localhost:{port}/", timeout=10):  # noqa: S310 - the lab
                return True
        except urllib.error.HTTPError:
            return True  # up, if not at /
        except Exception:  # noqa: BLE001 - not up yet
            time.sleep(2)
    return False


def scan(yawast, name, out_dir):
    out = os.path.join(out_dir, name + ".json")
    subprocess.run([yawast, "scan", f"http://localhost:{SERVICES[name]}/", "--checks",
                    "recon.root,discovery.crawl,http.graphql", "--format", "json", "-o", out],
                   check=False, capture_output=True)
    with open(out) as f:
        report = json.load(f)
    rows = []
    for f in report.get("findings", []):
        if not f["rule_id"].startswith("http.graphql."):
            continue
        path = "/" + f["location"]["url"].split("/", 3)[3]
        detail = f.get("evidence", {}).get("data", {}).get(DETAIL.get(f["rule_id"], ""), "")
        rows.append(f'{f["rule_id"]} {path} ({f.get("confidence", "")})' + (f": {detail}" if detail else ""))
    return name, sorted(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--out", default="")
    ap.add_argument("--write-expected", action="store_true", help="record these results as expected.json")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    for port in SERVICES.values():
        if not wait_ready(port):
            sys.exit(f"port {port} isn't ready (docker compose up -d --build)")
    out_dir = args.out or tempfile.mkdtemp(prefix="graphql-lab-")
    os.makedirs(out_dir, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        got = dict(pool.map(lambda n: scan(args.yawast, n, out_dir), SERVICES))

    path = os.path.join(HERE, "expected.json")
    expected = {}
    if os.path.exists(path) and not args.write_expected:
        with open(path) as f:
            expected = json.load(f)
    mismatches = []
    for name in SERVICES:
        rows, want = got[name], expected.get(name)
        print(f"{name}:" + ("" if rows else " none"))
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
            json.dump({n: got[n] for n in SERVICES}, f, indent=1)
            f.write("\n")
        print(f"wrote {path}")
    for m in mismatches:
        print("UNEXPECTED: " + m)
    sys.exit(1 if mismatches else 0)


if __name__ == "__main__":
    main()
