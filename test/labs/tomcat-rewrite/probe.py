#!/usr/bin/env python3
"""Scans each Tomcat in the lab with apps.tomcat.rewrite and
inject.path-traversal, once per query parameter (--param), and compares
the results with expected.json.

    python3 probe.py [yawast] [--out DIR] [--write-expected]

Each cell is the check that read /WEB-INF/web.xml and how (the CVE's depth
and payload, or the traversal technique), or "-".
Exits non-zero when a result differs from expected.json.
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
SERVICES = {"rewrite-9": 8941, "rewrite-9-fixed": 8942, "rewrite-10": 8943, "rewrite-10-fixed": 8944,
            "rewrite-11": 8945, "rewrite-11-fixed": 8946}
# parameter: what it is
PARAMS = {"file": "/download?file= (query into /files/)", "name": "/page?name= (into /pages/, .html added)",
          "doc": "/manual?doc= (into /docs/guide/)", "img": "/image?img= (only safe characters)",
          "f": "/read.jsp?f= (the application's own traversal: getResourceAsStream)",
          "g": "/read-file.jsp?g= (the application's own traversal: getRealPath and File, two directories down)",
          "s": "/read-safe.jsp?s= (a canonical path checked)"}


def ready(port):
    for _ in range(100):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5):  # noqa: S310 - the lab
                return True
        except Exception:  # noqa: BLE001 - not up yet
            time.sleep(2)
    return False


def scan(yawast, service, param, out_dir):
    out = os.path.join(out_dir, f"{service}-{param}.json")
    subprocess.run([yawast, "scan", f"http://127.0.0.1:{SERVICES[service]}/", "--checks",
                    "recon.root,discovery.crawl,apps.tomcat.rewrite,inject.path-traversal", "--param", param, "--format", "json", "-o", out],
                   check=False, capture_output=True)
    with open(out) as f:
        report = json.load(f)
    cells = []
    for f in report.get("findings", []):
        data = f["evidence"].get("data", {})
        if f["rule_id"] == "app.tomcat.cve-2025-55752":
            cells.append(f'CVE-2025-55752, depth {data.get("depth")}: {f["evidence"].get("payload", "")}')
        elif f["rule_id"] == "inject.path-traversal":
            cells.append(f'path traversal ({data.get("technique")}): {f["evidence"].get("payload", "")}')
    return service, param, ", ".join(cells) or "-"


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
    out_dir = args.out or tempfile.mkdtemp(prefix="tomcat-rewrite-lab-")
    os.makedirs(out_dir, exist_ok=True)
    jobs = [(s, p) for s in SERVICES for p in PARAMS]
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        got = {}
        for s, p, cell in pool.map(lambda j: scan(args.yawast, j[0], j[1], out_dir), jobs):
            got.setdefault(s, {})[p] = cell
    path = os.path.join(HERE, "expected.json")
    expected = {}
    if os.path.exists(path) and not args.write_expected:
        with open(path) as f:
            expected = json.load(f)
    mismatches = []
    for p, what in PARAMS.items():
        print(what)
        for s in SERVICES:
            cell, want = got[s][p], expected.get(s, {}).get(p)
            mark = ""
            if want is not None and cell != want:
                mark = f"  ⚠ expected {want}"
                mismatches.append(f"{s} {p}: got {cell}, expected {want}")
            print(f"  {s:18} {cell}{mark}")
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
