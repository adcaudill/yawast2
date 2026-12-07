#!/usr/bin/env python3
"""Scans the WordPress lab's sites with yawast (a full scan, --level
intrusive) and reports what it found about each, compared with
expected.json: the WordPress checks' results, and every rule reported, so a
false positive on WordPress shows as a difference too.

    python3 probe.py [yawast] [--only current,old] [--out DIR] [--write-expected]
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

SITES = {"current": "http://127.0.0.1:8971/", "old": "http://127.0.0.1:8972/blog/", "hardened": "http://127.0.0.1:8973/"}
HERE = os.path.dirname(os.path.abspath(__file__))


def ready(url):
    for _ in range(100):
        try:
            with urllib.request.urlopen(url + "wp-login.php", timeout=10) as r:
                if r.status == 200 and b"loginform" in r.read():
                    return True
        except Exception:  # noqa: BLE001 - not up yet
            pass
        time.sleep(3)
    return False


def summarize(report):
    """The rows of the matrix, from one site's report."""
    fs = report.get("findings", [])

    def of(rule):
        return [f for f in fs if f["rule_id"] == rule]

    def data(f):
        return f.get("evidence", {}).get("data", {})

    users = {data(f).get("technique", "?"): data(f).get("users", "") for f in of("app.wordpress.user-enum")}
    version = next((f"{o['value']} ({o['data'].get('source')}, {o['data'].get('status')})" for o in report.get("observations", [])
                    if o["kind"] == "technology" and o.get("subject") == "WordPress"), "-")
    outdated = [f for f in of("software.outdated") + of("software.unsupported") if data(f).get("product") == "WordPress"]
    login = of("auth.user-enum.response") + of("auth.user-enum.timing")
    return {
        "wordpress version": version,
        "wordpress outdated": data(outdated[0]).get("reason", "?") if outdated else "-",
        "users: REST API": users.get("REST API", "-"),
        "users: author archives": users.get("author archives", "-"),
        "users: sign-in form": ", ".join(sorted(f"{data(f).get('username')} ({f['rule_id'].rsplit('.', 1)[1]})" for f in login)) or "-",
        "plugin path disclosure": str(len(of("app.wordpress.path-disclosure"))),
        "X-Pingback": "yes" if of("http.headers.x-pingback.disclosure") else "-",
        "version files": ", ".join(sorted(f["location"]["url"].rsplit("/", 1)[1] for f in of("http.files.version-file"))) or "-",
        "rules": ", ".join(sorted({f["rule_id"] for f in fs})),
    }


def scan(yawast, site, out_dir):
    out = os.path.join(out_dir, f"{site}.json")
    subprocess.run([yawast, "scan", SITES[site], "--level", "intrusive", "--format", "json", "-o", out],
                   check=False, capture_output=True)
    with open(out) as f:
        return site, summarize(json.load(f))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--only", default="")
    ap.add_argument("--out", default="")
    ap.add_argument("--write-expected", action="store_true")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    sites = [s for s in SITES if not args.only or s in args.only.split(",")]
    for s in sites:
        if not ready(SITES[s]):
            sys.exit(f"{s} isn't ready (docker compose up -d, and wait for the setup service to finish)")
    out_dir = args.out or tempfile.mkdtemp(prefix="wordpress-lab-")
    os.makedirs(out_dir, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(len(sites)) as pool:
        results = dict(pool.map(lambda s: scan(args.yawast, s, out_dir), sites))
    path = os.path.join(HERE, "expected.json")
    expected = {}
    if os.path.exists(path) and not args.write_expected:
        with open(path) as f:
            expected = json.load(f)
    mismatches = []
    for s in sites:
        print(f"== {s} ({SITES[s]})")
        for row, got in results[s].items():
            want = expected.get(s, {}).get(row)
            mark = ""
            if want is not None and got != want:
                mark = "  ⚠ expected: " + want
                mismatches.append(f"{s} {row}: got {got!r}, expected {want!r}")
            print(f"  {row:24} {got}{mark}")
    print(f"\nreports in {out_dir}")
    if args.write_expected:
        with open(path, "w") as f:
            json.dump(results, f, indent=1)
        print(f"wrote {path}")
    for m in mismatches:
        print("UNEXPECTED: " + m)
    sys.exit(1 if mismatches else 0)


if __name__ == "__main__":
    main()
