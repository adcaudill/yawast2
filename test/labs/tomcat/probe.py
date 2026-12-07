#!/usr/bin/env python3
"""Scans the Tomcat lab's services with yawast (a full scan, --level
intrusive) and reports what it found about each, compared with
expected.json: the Tomcat checks' results, files the scan left on the
server, whether the scan locked out a real account, and every rule
reported, so a false positive shows as a difference too.

    python3 probe.py [yawast] [--only current,managers] [--out DIR] [--write-expected]
"""
import argparse
import base64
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

SERVICES = {"current": 8981, "put-vuln": 8982, "put-fixed": 8983, "managers": 8984, "managers-strong": 8985, "hardened": 8986,
            "session-put-9": 8931, "session-put-9-fixed": 8932, "session-put-10": 8933, "session-put-10-fixed": 8934,
            "session-put-11": 8935, "session-put-11-fixed": 8936, "session-readonly": 8937, "session-nopartial": 8938,
            "put-memory-sessions": 8939}
HERE = os.path.dirname(os.path.abspath(__file__))
COMPOSE = ["docker", "compose", "-f", os.path.join(HERE, "compose.yaml")]


def status(url, auth=None):
    req = urllib.request.Request(url)
    if auth:
        req.add_header("Authorization", "Basic " + base64.b64encode(auth.encode()).decode())
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:  # noqa: BLE001 - not up
        return 0


def ready(port):
    for _ in range(100):
        if status(f"http://127.0.0.1:{port}/") == 200:
            return True
        time.sleep(3)
    return False


def in_container(service, *cmd):
    return subprocess.run(COMPOSE + ["exec", "-T", service, *cmd], capture_output=True, text=True, check=False).stdout


def summarize(service, report):
    fs = report.get("findings", [])

    def of(rule):
        return [f for f in fs if f["rule_id"] == rule]

    def data(f):
        return f.get("evidence", {}).get("data", {})

    obs = report.get("observations", [])
    tomcat = next((f"{o['value']} ({o['data'].get('status')})" for o in obs
                   if o["kind"] == "technology" and o.get("subject") == "Apache Tomcat"), "-")
    stack = next((o["data"] for o in obs if o["kind"] == "stack"), {})
    leftovers = in_container(service, "find", "/usr/local/tomcat/webapps", "-name", "yawast*").split()
    row = {
        "tomcat version": tomcat,
        "stack": ", ".join(f"{k}: {v}" for k, v in sorted(stack.items()) if k in ("server", "language")) or "-",
        "version banners": ", ".join(sorted({f["evidence"].get("highlight", "") for f in of("http.errors.version-disclosure")})) or "-",
        "release notes": ", ".join(sorted(f["location"]["url"].split(f":{SERVICES[service]}", 1)[1] for f in of("http.files.version-file"))) or "-",
        "manager exposed": "yes" if of("app.tomcat.manager") else "-",
        "host-manager exposed": "yes" if of("app.tomcat.host-manager") else "-",
        "default credentials": ", ".join(sorted(f"{data(f).get('console')} {data(f).get('username')}/{data(f).get('password')}"
                                                for f in of("app.tomcat.manager-password"))) or "-",
        "PUT upload": ", ".join(data(f).get("variant", "?") for f in of("app.tomcat.put-rce")) or "-",
        "CVE-2025-24813": ", ".join(f'{f["confidence"]}, session loaded' for f in of("app.tomcat.cve-2025-24813")) or "-",
        "files left": ", ".join(os.path.basename(p) for p in leftovers) or "-",
        "examples app": "yes" if of("app.tomcat.examples") else "-",
        "directory listing": ", ".join(sorted(f["location"]["url"].split(f":{SERVICES[service]}", 1)[1]
                                              for f in of("http.files.directory-listing"))) or "-",
        "struts samples": str(len(of("app.struts.sample"))),
    }
    if service == "managers-strong":
        pw = in_container(service, "cat", "/lab-admin-password").strip()
        code = status(f"http://127.0.0.1:{SERVICES[service]}/manager/html", "admin:" + pw)
        row["admin signs in after"] = "yes" if code == 200 else f"no ({code}: locked out?)"
    row["rules"] = ", ".join(sorted({f["rule_id"] for f in fs}))
    return row


def scan(yawast, service, out_dir):
    out = os.path.join(out_dir, f"{service}.json")
    subprocess.run([yawast, "scan", f"http://127.0.0.1:{SERVICES[service]}/", "--level", "intrusive", "--format", "json", "-o", out],
                   check=False, capture_output=True)
    with open(out) as f:
        return service, summarize(service, json.load(f))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--only", default="")
    ap.add_argument("--out", default="")
    ap.add_argument("--write-expected", action="store_true")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    services = [s for s in SERVICES if not args.only or s in args.only.split(",")]
    for s in services:
        if not ready(SERVICES[s]):
            sys.exit(f"{s} isn't ready (docker compose up -d --build)")
    out_dir = args.out or tempfile.mkdtemp(prefix="tomcat-lab-")
    os.makedirs(out_dir, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(len(services)) as pool:
        results = dict(pool.map(lambda s: scan(args.yawast, s, out_dir), services))
    path = os.path.join(HERE, "expected.json")
    expected = {}
    if os.path.exists(path) and not args.write_expected:
        with open(path) as f:
            expected = json.load(f)
    mismatches = []
    for s in services:
        print(f"== {s} (http://127.0.0.1:{SERVICES[s]}/)")
        for row, got in results[s].items():
            want = expected.get(s, {}).get(row)
            mark = ""
            if want is not None and got != want:
                mark = "  ⚠ expected: " + want
                mismatches.append(f"{s} {row}: got {got!r}, expected {want!r}")
            print(f"  {row:22} {got}{mark}")
    print(f"\nreports in {out_dir}")
    if args.write_expected:
        recorded = {}
        if os.path.exists(path):
            with open(path) as f:
                recorded = json.load(f)
        recorded.update(results)  # --only records just those services
        with open(path, "w") as f:
            json.dump({s: recorded[s] for s in SERVICES if s in recorded}, f, indent=1)
        print(f"wrote {path}")
    for m in mismatches:
        print("UNEXPECTED: " + m)
    sys.exit(1 if mismatches else 0)


if __name__ == "__main__":
    main()
