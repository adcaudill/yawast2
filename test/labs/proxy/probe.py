#!/usr/bin/env python3
"""Scans each service in the lab with recon.proxy and the Apache and Tomcat
checks (by pattern, so the stack decides which run), and compares, for each,
the proxy observation (tiers), and whether apps.apache.traversal and
apps.tomcat.partial-put ran, with expected.json.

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

HERE = os.path.dirname(os.path.abspath(__file__))
SERVICES = {"nginx-apache": 8581, "nginx-apache2449": 8582, "haproxy-apache": 8583, "envoy-nginx": 8584,
            "varnish-apache": 8585, "apache-tomcat": 8586, "nginx-tomcat": 8587, "squid-apache": 8588,
            "apache-alone": 8589, "nginx-alone": 8590, "tomcat-alone": 8591, "express-alone": 8592}
CHECKS = ["apps.apache.traversal", "apps.tomcat.partial-put"]


def scan(yawast, name, out_dir):
    out = os.path.join(out_dir, name + ".json")
    subprocess.run([yawast, "scan", "http://127.0.0.1:%d/" % SERVICES[name], "--checks",
                    "recon.root,recon.proxy,recon.stack,discovery.files,apps.apache.*,apps.tomcat.*",
                    "--level", "intrusive", "--format", "json", "-o", out], check=False, capture_output=True)
    with open(out) as f:
        r = json.load(f)
    got = {}
    for o in r.get("observations", []):
        if o["kind"] == "proxy":
            d = o.get("data", {})
            got["proxy"] = "%s (front %s, origin %s)" % (o["value"], d.get("front", "?"), d.get("origin", "?"))
        if o["kind"] == "stack":
            got["stack"] = o["value"]
    for c in r.get("checks", []):
        if c["id"] in CHECKS:
            got[c["id"]] = "ran" if c["status"] != "skipped" else c.get("reason", "skipped")
    return name, got


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--out", default="")
    ap.add_argument("--write-expected", action="store_true")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    out_dir = args.out or tempfile.mkdtemp(prefix="proxy-lab-")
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
        print(s)
        for k in ["proxy", "stack"] + CHECKS:
            v, want, mark = got[s].get(k, "-"), expected.get(s, {}).get(k), ""
            if want is not None and v != want:
                mark = "  ⚠ expected " + want
                mismatches.append("%s %s: got %s, expected %s" % (s, k, v, want))
            print("  %-24s %s%s" % (k, v, mark))
    print("\nreports in " + out_dir)
    if args.write_expected:
        with open(path, "w") as f:
            json.dump(got, f, indent=1)
            f.write("\n")
        print("wrote " + path)
    for m in mismatches:
        print("UNEXPECTED: " + m)
    sys.exit(1 if mismatches else 0)


if __name__ == "__main__":
    main()
