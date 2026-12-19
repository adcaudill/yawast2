#!/usr/bin/env python3
"""Scans each front end in the lab with the request smuggling check
(http.smuggling, at --level dangerous, so CVE-2021-40346's probe runs too)
and compares what it reports (the type and the form of Transfer-Encoding,
or the CVE) with expected.json.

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
SERVICES = {"haproxy205-legacy": 8551, "haproxy2024-legacy": 8552, "haproxy2024-htx": 8553, "haproxy20-htx": 8554,
            "haproxy30": 8555, "nginx": 8556, "haproxy205-py": 8557, "haproxy30-py": 8558,
            "haproxy2024-htx-py": 8559, "haproxy20-htx-py": 8560}


def ready(port):
    for _ in range(60):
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
                    "recon.root,http.smuggling", "--level", "dangerous", "--format", "json", "-o", out],
                   check=False, capture_output=True)
    with open(out) as f:
        report = json.load(f)
    def describe(d):
        if "transfer_encoding" in d:
            return f'{d["type"]}, Transfer-Encoding with {d["transfer_encoding"]}'
        return f'{d["type"]}, {d["cve"].split(" ")[0]}'
    got = sorted(describe(f["evidence"]["data"]) for f in report.get("findings", []) if f["rule_id"] == "http.smuggling")
    return name, ", ".join(got) or "-"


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
    out_dir = args.out or tempfile.mkdtemp(prefix="smuggling-lab-")
    os.makedirs(out_dir, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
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
        print(f"{s:17} {got[s]}{mark}")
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
