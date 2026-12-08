#!/usr/bin/env python3
"""Scans the lab: each server with http.desync (--level intrusive) and
http.desync.confirm (--level dangerous), and each HTTP/2 target with
http.http2, and compares the results with expected.json.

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
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
DESYNC = {"httpd2452": 8561, "httpd2453": 8562, "httpd2452-reqtimeout": 8572, "varnish701": 8563, "varnish702": 8564, "nginx": 8565}
HTTP2 = {"envoy (TLS)": "https://127.0.0.1:8567/", "envoy (plain)": "http://127.0.0.1:8566/",
         "nginx-h2 (TLS)": "https://127.0.0.1:8569/", "nginx-h2 (plain)": "http://127.0.0.1:8568/",
         "nginx-h1 (TLS)": "https://127.0.0.1:8571/", "nginx-h1 (plain)": "http://127.0.0.1:8570/"}


def scan(yawast, out_dir, name, target, checks, level):
    out = os.path.join(out_dir, (name + "-" + level).replace(" ", "_").replace("(", "").replace(")", "") + ".json")
    subprocess.run([yawast, "scan", target, "--checks", checks, "--level", level, "--format", "json", "-o", out],
                   check=False, capture_output=True)
    with open(out) as f:
        return json.load(f)


def desync(yawast, out_dir, name):
    got = []
    for level in ("intrusive", "dangerous"):
        r = scan(yawast, out_dir, name, "http://127.0.0.1:%d/" % DESYNC[name],
                 "recon.root,discovery.crawl,http.desync,http.desync.confirm", level)
        fs = ["%s %s %s" % (f["rule_id"], urllib.parse.urlsplit(f["location"]["url"]).path, f["confidence"])
              for f in r.get("findings", []) if f["rule_id"].startswith("http.desync.")]
        got.append("%s: %s" % (level, ", ".join(sorted(fs)) or "-"))
    return name, "; ".join(got)


def http2(yawast, out_dir, name):
    r = scan(yawast, out_dir, name, HTTP2[name], "recon.root,http.http2", "safe")
    obs = [o["value"] for o in r.get("observations", []) if o["kind"] == "http2"]
    rules = [f["rule_id"] for f in r.get("findings", []) if f["rule_id"].startswith("http.http2")]
    return name, ", ".join(obs + rules) or "-"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--out", default="")
    ap.add_argument("--write-expected", action="store_true")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    out_dir = args.out or tempfile.mkdtemp(prefix="desync-lab-")
    os.makedirs(out_dir, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        jobs = [pool.submit(desync, args.yawast, out_dir, n) for n in DESYNC]
        jobs += [pool.submit(http2, args.yawast, out_dir, n) for n in HTTP2]
        got = dict(j.result() for j in jobs)
    path = os.path.join(HERE, "expected.json")
    expected = {}
    if os.path.exists(path) and not args.write_expected:
        with open(path) as f:
            expected = json.load(f)
    mismatches = []
    for name in list(DESYNC) + list(HTTP2):
        want, mark = expected.get(name), ""
        if want is not None and got[name] != want:
            mark = "  ⚠ expected " + want
            mismatches.append("%s: got %s, expected %s" % (name, got[name], want))
        print("%-22s %s%s" % (name, got[name], mark))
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
