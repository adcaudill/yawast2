#!/usr/bin/env python3
"""Scans each Apache httpd in the lab with apps.apache.proxy-ssrf, twice
(with the connection pool cold, then warm), compares the findings with
expected.json, and then checks that ordinary requests still get the right
pages: the probe must leave the site working for other visitors.

    python3 probe.py [yawast] [--out DIR] [--write-expected]
"""
import argparse
import concurrent.futures
import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SERVICES = {"proxy-2448": 8987, "proxy-2448-api": 8988, "proxy-2449": 8989, "static-2448": 8990}
# What ordinary requests must keep getting: path, a string in the page.
PAGES = {"proxy-2448": [("/", "Backend app"), ("/api/status", '"ok"')],
         "proxy-2448-api": [("/", "<h1>Front</h1>"), ("/api/status", '"ok"')],
         "proxy-2449": [("/", "Backend app"), ("/api/status", '"ok"')],
         "static-2448": [("/", "<h1>Front</h1>")]}


def get(port, path):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        c.request("GET", path)
        r = c.getresponse()
        return r.status, r.read().decode("latin-1")
    except Exception:  # noqa: BLE001 - not up, or broken: counted
        return 0, ""
    finally:
        c.close()


def scan(yawast, name, out_dir, n):
    out = os.path.join(out_dir, f"{name}-{n}.json")
    port = SERVICES[name]
    # localhost, not 127.0.0.1: the server reaches itself by the name scanned
    subprocess.run([yawast, "scan", f"http://localhost:{port}/", "--checks",
                    "recon.root,discovery.crawl,apps.apache.proxy-ssrf", "--format", "json", "-o", out],
                   check=False, capture_output=True)
    with open(out) as f:
        report = json.load(f)
    got = []
    for f in report.get("findings", []):
        if f["rule_id"] == "app.apache.cve-2021-40438":
            req = f["evidence"]["data"]["requested"].split(str(port), 1)[1]
            if "/yw" in req:
                req = req[:req.index("/yw") + 3] + "…"
            got.append(f'{f["location"]["url"].split(str(port), 1)[1]} answered as {req}')
    return ", ".join(sorted(got)) or "-"


def visitors(name):
    port, wrong = SERVICES[name], 0
    for p, mark in PAGES[name]:
        for _ in range(50):
            st, b = get(port, p)
            wrong += st != 200 or mark not in b
        with concurrent.futures.ThreadPoolExecutor(20) as ex:
            wrong += sum(st != 200 or mark not in b for st, b in ex.map(lambda _: get(port, p), range(40)))
    return wrong


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--out", default="")
    ap.add_argument("--write-expected", action="store_true")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    for s, port in SERVICES.items():
        for _ in range(60):
            if get(port, "/")[0]:
                break
            time.sleep(2)
        else:
            sys.exit(f"{s} isn't ready (docker compose up -d --build)")
    out_dir = args.out or tempfile.mkdtemp(prefix="apache-proxy-lab-")
    os.makedirs(out_dir, exist_ok=True)
    got = {}
    for s in SERVICES:
        cold, warm = scan(args.yawast, s, out_dir, 1), scan(args.yawast, s, out_dir, 2)
        got[s] = {"found": cold if cold == warm else f"{cold} (cold); {warm} (warm)",
                  "visitors' wrong answers": str(visitors(s))}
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
            print(f"{s:15} {row:24} {cell}{mark}")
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
