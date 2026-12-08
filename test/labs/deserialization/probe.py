#!/usr/bin/env python3
"""Scans each service in the lab with inject.deserialization (--level
intrusive) and compares the findings with expected.json.

    python3 probe.py [yawast] [--out DIR] [--write-expected]

Each scan is set up as a tester would: the own apps from their home pages;
vulhub's unpickle app with its cookie given (--cookie; the app reads it but
never sets it), once shown on the page and once not (blind); the API apps
with an OpenAPI description of their request bodies (openapi/); Shiro as is.
"""
import argparse
import base64
import concurrent.futures
import json
import os
import pickle
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))


def pickled(obj):
    return base64.b64encode(pickle.dumps(obj, protocol=3)).decode()  # the app's Python 3.6 reads up to 4


SCANS = {  # name: (url, extra arguments)
    "python-pickle": ("http://127.0.0.1:8850/", []),
    "php-unserialize": ("http://127.0.0.1:8851/", []),
    "java-ois": ("http://127.0.0.1:8852/profile", []),
    "ruby-marshal": ("http://127.0.0.1:8853/", []),
    "node-serialize": ("http://127.0.0.1:8854/", []),
    "dotnet": ("http://127.0.0.1:8855/", []),
    "vulhub-unpickle": ("http://127.0.0.1:8856/", ["--cookie", "user=" + pickled({"username": "alice"})]),
    "vulhub-unpickle (blind)": ("http://127.0.0.1:8856/", ["--cookie", "user=" + pickled({"id": 5})]),
    "fastjson-1224": ("http://127.0.0.1:8857/", ["--openapi", os.path.join(HERE, "openapi", "fastjson.yaml")]),
    "fastjson-1245": ("http://127.0.0.1:8858/", ["--openapi", os.path.join(HERE, "openapi", "fastjson.yaml")]),
    "jackson-288": ("http://127.0.0.1:8859/", ["--openapi", os.path.join(HERE, "openapi", "jackson.yaml")]),
    "shiro-124": ("http://127.0.0.1:8860/", []),
    "xstream-1415": ("http://127.0.0.1:8861/", ["--openapi", os.path.join(HERE, "openapi", "xstream.yaml")]),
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
    url, extra = SCANS[name]
    out = os.path.join(out_dir, name.replace(" ", "_").replace("(", "").replace(")", "") + ".json")
    checks = "recon.root,discovery.crawl,discovery.openapi,inject.deserialization"
    subprocess.run([yawast, "scan", url, "--level", "intrusive", "--checks", checks, "--format", "json", "-o", out, *extra],
                   check=False, capture_output=True)
    with open(out) as f:
        report = json.load(f)
    rows = []
    for f in report.get("findings", []):
        if not f["rule_id"].startswith("inject.deserialization"):
            continue
        d = f["evidence"].get("data", {})
        how = d.get("technique", "pattern only")
        rows.append(f'{f["rule_id"]} ({f["confidence"]}): {d.get("in")}, {d.get("format")}: {how}')
    return name, sorted(rows)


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
            sys.exit(f"{name} isn't ready (docker compose up -d --build)")
    out_dir = args.out or tempfile.mkdtemp(prefix="deserialization-lab-")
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
