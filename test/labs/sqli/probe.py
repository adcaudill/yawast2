#!/usr/bin/env python3
"""Scans the SQL injection lab with yawast and reports, for each database,
which endpoints inject.sqli found and with which technique, as a matrix, and
compares it with expected.json.

    python3 probe.py [yawast] [--only mysql,postgres] [--out DIR] [--markdown FILE]

Each database's part of the app (/mysql/, /postgres/, ...) is scanned on its
own (crawl, OpenAPI, inject.sqli, --level intrusive), in parallel. Exits
non-zero when a result differs from expected.json: a regression, or a gap
closed (update expected.json then).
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

BASE = "http://127.0.0.1:8601"
DATABASES = ["mysql", "mariadb", "postgres", "mssql", "oracle", "sqlite"]
HERE = os.path.dirname(os.path.abspath(__file__))
LETTER = {"error-based": "E", "boolean-based": "B", "time-based": "T"}


def wait_ready(db, timeout=600):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{BASE}/{db}/ready", timeout=10) as r:
                if r.status == 200:
                    return True
        except Exception:  # noqa: BLE001 - not up yet
            pass
        time.sleep(3)
    return False


def scan(yawast, db, out_dir):
    out = os.path.join(out_dir, f"{db}.json")
    started = time.time()
    subprocess.run([yawast, "scan", f"{BASE}/{db}/", "--level", "intrusive", "--time-delay", "2s",
                    "--checks", "recon.root,discovery.target,discovery.crawl,discovery.openapi,discovery.inputs,inject.sqli",
                    "--format", "json", "-o", out], check=False, capture_output=True)
    with open(out) as f:
        report = json.load(f)
    results = {}
    for f in report.get("findings", []):
        if f["rule_id"] != "inject.sqli":
            continue
        loc = f["location"]
        path = loc["url"].split(f"/{db}/", 1)[1].split("?", 1)[0]
        key = path if path.count("/") == 1 else path  # ctx/mode, or form, api/search, ...
        data = f.get("evidence", {}).get("data", {})
        results[key] = {"technique": data.get("technique", "?"), "dbms": data.get("dbms", ""),
                        "parameter": loc.get("parameter", ""), "in": loc.get("parameter_in", "")}
    return db, results, round(time.time() - started)


def endpoints():
    contexts = ["int", "str", "dquote", "like", "paren", "func", "in", "order", "limit", "insert"]
    modes = ["error", "json", "generic", "blind", "safe"]
    rows = [f"{c}/{m}" for c in contexts for m in modes]
    return rows + ["form", "form-safe", "api/search", "cookie", "header"]


def cell(r):
    return LETTER.get(r["technique"], "?") if r else "-"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--only", default="")
    ap.add_argument("--out", default="")
    ap.add_argument("--markdown", default="")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    dbs = [d for d in DATABASES if not args.only or d in args.only.split(",")]
    for db in dbs:
        if not wait_ready(db):
            sys.exit(f"{db} isn't ready (docker compose up -d --build)")
    out_dir = args.out or tempfile.mkdtemp(prefix="sqli-lab-")
    os.makedirs(out_dir, exist_ok=True)
    results, took = {}, {}
    with concurrent.futures.ThreadPoolExecutor(len(dbs)) as pool:
        for db, res, secs in pool.map(lambda d: scan(args.yawast, d, out_dir), dbs):
            results[db], took[db] = res, secs

    expected = {}
    path = os.path.join(HERE, "expected.json")
    if os.path.exists(path):
        with open(path) as f:
            expected = json.load(f)

    # Six scans at once load one machine (Oracle's counted delays are CPU
    # time, SQL Server may be emulated), and a request that times out hides
    # a result: a database whose results differ is scanned again, alone,
    # before the difference counts.
    def differs(db):
        return any(cell(results[db].get(ep)) not in want.get("want", [])
                   for ep, want in expected.get(db, {}).items())
    for db in [d for d in dbs if expected and differs(d)]:
        print(f"{db}: unexpected results; scanning it again on its own", file=sys.stderr)
        _, results[db], took[db] = scan(args.yawast, db, out_dir)

    # The matrix: E error-based, B boolean-based, T time-based, - not found;
    # n/a where the database has no such context.
    available = {db: {k for k in endpoints() if not (k.startswith("dquote/") and db not in ("mysql", "mariadb", "sqlite"))}
                 for db in dbs}
    lines = ["| endpoint | " + " | ".join(dbs) + " |", "|---|" + "---|" * len(dbs)]
    mismatches = []
    for ep in endpoints():
        row = []
        for db in dbs:
            if ep not in available[db]:
                row.append("n/a")
                continue
            got = cell(results[db].get(ep))
            want = expected.get(db, {}).get(ep, {}).get("want")
            mark = ""
            if want is not None and got not in want:
                mark = " ⚠"
                mismatches.append(f"{db} {ep}: got {got}, expected {want}")
            row.append(got + mark)
        lines.append(f"| {ep} | " + " | ".join(row) + " |")
    table = "\n".join(lines)
    print(table)
    print()
    print("scan time: " + ", ".join(f"{db} {took[db]}s" for db in dbs) + f"; reports in {out_dir}")
    if args.markdown:
        with open(args.markdown, "w") as f:
            f.write(table + "\n")
    with open(os.path.join(out_dir, "results.json"), "w") as f:
        json.dump(results, f, indent=1, sort_keys=True)
    for m in mismatches:
        print("UNEXPECTED: " + m)
    sys.exit(1 if mismatches else 0)


if __name__ == "__main__":
    main()
