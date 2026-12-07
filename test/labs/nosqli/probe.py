#!/usr/bin/env python3
"""Scans the NoSQL injection lab with yawast and reports, for each app,
which endpoints inject.nosqli found and how, as a matrix, compared with
expected.json.

    python3 probe.py [yawast] [--only express,php] [--out DIR] [--write-expected]

Each app (/express/, /flask/, /php/) is scanned on its own (crawl, OpenAPI,
inject.nosqli, --level intrusive), in parallel. Exits non-zero when a result
differs from expected.json.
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

APPS = {"express": 8701, "flask": 8702, "php": 8703}
HERE = os.path.dirname(os.path.abspath(__file__))
# O operator error, P operator ($ne/$eq), J JavaScript error, C JavaScript
# condition, T JavaScript delay, - not found.
LETTER = {"operator error": "O", "operator": "P", "javascript error": "J", "javascript condition": "C",
          "javascript delay": "T"}
CONTEXTS = ["find", "login", "where"]
MODES = ["error", "json", "generic", "blind", "safe"]


def endpoints(app):
    """The endpoint keys each app has: path and where the input goes."""
    out = []
    for ctx in CONTEXTS:
        for mode in MODES:
            if ctx == "login":
                out.append(f"{ctx}/{mode} body-form")
            else:
                out.append(f"{ctx}/{mode} query")
                if app == "express":
                    out.append(f"{ctx}/{mode} body-form")
            if app in ("express", "flask"):
                out.append(f"api/{ctx}/{mode} body-json")
    return out


def wait_ready(app, timeout=300):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{APPS[app]}/{app}/ready", timeout=10) as r:
                if r.status == 200:
                    return True
        except Exception:  # noqa: BLE001 - not up yet
            pass
        time.sleep(2)
    return False


def scan(yawast, app, out_dir):
    out = os.path.join(out_dir, f"{app}.json")
    subprocess.run([yawast, "scan", f"http://127.0.0.1:{APPS[app]}/{app}/", "--level", "intrusive", "--time-delay", "2s",
                    "--checks", "recon.root,discovery.crawl,discovery.openapi,discovery.inputs,inject.nosqli",
                    "--format", "json", "-o", out], check=False, capture_output=True)
    with open(out) as f:
        report = json.load(f)
    results = {}
    for f in report.get("findings", []):
        if f["rule_id"] != "inject.nosqli":
            continue
        loc = f["location"]
        path = loc["url"].split(f"/{app}/", 1)[1].split("?", 1)[0]
        results[f"{path} {loc.get('parameter_in', '')}"] = {
            "technique": f.get("evidence", {}).get("data", {}).get("technique", "?"), "parameter": loc.get("parameter", "")}
    return app, results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--only", default="")
    ap.add_argument("--out", default="")
    ap.add_argument("--write-expected", action="store_true", help="record these results as expected.json")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    apps = [a for a in APPS if not args.only or a in args.only.split(",")]
    for a in apps:
        if not wait_ready(a):
            sys.exit(f"{a} isn't ready (docker compose up -d --build)")
    out_dir = args.out or tempfile.mkdtemp(prefix="nosqli-lab-")
    os.makedirs(out_dir, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(len(apps)) as pool:
        results = dict(pool.map(lambda a: scan(args.yawast, a, out_dir), apps))

    path = os.path.join(HERE, "expected.json")
    expected = {}
    if os.path.exists(path) and not args.write_expected:
        with open(path) as f:
            expected = json.load(f)

    all_eps = []
    for a in APPS:
        for ep in endpoints(a):
            if ep not in all_eps:
                all_eps.append(ep)
    lines = ["| endpoint | " + " | ".join(apps) + " |", "|---|" + "---|" * len(apps)]
    mismatches = []
    record = {}
    for ep in all_eps:
        row = []
        for a in apps:
            if ep not in endpoints(a):
                row.append("n/a")
                continue
            r = results[a].get(ep)
            got = LETTER.get(r["technique"], "?") if r else "-"
            record.setdefault(a, {})[ep] = {"want": [got]}
            want = expected.get(a, {}).get(ep, {}).get("want")
            mark = ""
            if want is not None and got not in want:
                mark = " ⚠"
                mismatches.append(f"{a} {ep}: got {got}, expected {want}")
            row.append(got + mark)
        lines.append(f"| {ep} | " + " | ".join(row) + " |")
    print("\n".join(lines))
    print(f"\nreports in {out_dir}")
    if args.write_expected:
        with open(path, "w") as f:
            json.dump(record, f, indent=1)
        print(f"wrote {path}: add a gap note to every '-' that should be found")
    for m in mismatches:
        print("UNEXPECTED: " + m)
    sys.exit(1 if mismatches else 0)


if __name__ == "__main__":
    main()
