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
LETTER = {"error-based": "E", "boolean-based": "B", "time-based": "T", "out-of-band": "O", "out-of-band (stored)": "O", "toggled": "X"}
OOB_ARGS = ["--oob", "http://127.0.0.1:8640", "--oob-domain", "oast.lab", "--oob-token", "lab-only-oob-token",
            "--oob-wait", "20s"]
SECOND_ORDER = ["so/profile", "so/footer", "so/api/bio", "so/comments", "so/suggestions", "so/safe-profile"]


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


def scan(yawast, db, out_dir, oob=False):
    out = os.path.join(out_dir, f"{db}.json")
    started = time.time()
    # Every scan finds the second-order scenarios' stored values as they
    # began (a scan leaves values it stored behind).
    urllib.request.urlopen(urllib.request.Request(f"{BASE}/{db}/so/reset", method="POST"), timeout=30).read()
    # With --oob, at the dangerous level: second-order SQL injection then
    # stores SQL that looks a host up, and leaves it.
    subprocess.run([yawast, "scan", f"{BASE}/{db}/", "--level", "dangerous" if oob else "intrusive", "--time-delay", "2s",
                    "--checks", "recon.root,discovery.target,discovery.crawl,discovery.openapi,discovery.inputs,"
                    "inject.sqli,inject.sqli.second-order",
                    "--format", "json", "-o", out] + (OOB_ARGS if oob else []), check=False, capture_output=True)
    findings = []
    with open(out) as f:
        findings += json.load(f).get("findings", [])
    if oob:
        # The async endpoints, on their own: the probes a worker runs later
        # would load the database while the time-based rows are timed.
        aout = os.path.join(out_dir, f"{db}-async.json")
        subprocess.run([yawast, "scan", f"{BASE}/{db}/async/", "--level", "intrusive", "--time-delay", "2s",
                        "--checks", "recon.root,discovery.target,discovery.crawl,inject.sqli",
                        "--format", "json", "-o", aout] + OOB_ARGS, check=False, capture_output=True)
        with open(aout) as f:
            findings += json.load(f).get("findings", [])
    results = {}
    for f in findings:
        if f["rule_id"] not in ("inject.sqli", "inject.sqli.second-order"):
            continue
        loc = f["location"]
        path = loc["url"].split(f"/{db}/", 1)[1].split("?", 1)[0]
        # ctx/mode, or form, api/search, ...; second-order findings by the
        # input that stores.
        if path.startswith("async/"):
            path = path.split("/", 1)[1] + "/async"  # async/int is the int context's async mode
        key = ("2nd:" if f["rule_id"] == "inject.sqli.second-order" else "") + path
        data = f.get("evidence", {}).get("data", {})
        results[key] = {"technique": data.get("technique", "?"), "dbms": data.get("dbms", ""),
                        "parameter": loc.get("parameter", ""), "in": loc.get("parameter_in", "")}
    return db, results, round(time.time() - started)


def endpoints(oob=False):
    contexts = ["int", "str", "dquote", "like", "paren", "func", "in", "order", "limit", "insert"]
    modes = ["error", "json", "generic", "blind", "safe"] + (["async"] if oob else [])
    rows = [f"{c}/{m}" for c in contexts for m in modes]
    return rows + ["form", "form-safe", "api/search", "cookie", "header"] + ["2nd:" + e for e in SECOND_ORDER]


def cell(r):
    return LETTER.get(r["technique"], "?") if r else "-"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--only", default="")
    ap.add_argument("--out", default="")
    ap.add_argument("--markdown", default="")
    ap.add_argument("--oob", action="store_true", help="with the lab's interactsh-server (want_oob in expected.json)")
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
        for db, res, secs in pool.map(lambda d: scan(args.yawast, d, out_dir, args.oob), dbs):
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
    def wanted(db, ep):
        e = expected.get(db, {}).get(ep, {})
        return e.get("want_oob", e.get("want")) if args.oob else e.get("want")

    def differs(db):
        return any(cell(results[db].get(ep)) not in (wanted(db, ep) or [])
                   for ep in expected.get(db, {}) if args.oob or not ep.endswith("/async"))
    for db in [d for d in dbs if expected and differs(d)]:
        print(f"{db}: unexpected results; scanning it again on its own", file=sys.stderr)
        _, results[db], took[db] = scan(args.yawast, db, out_dir, args.oob)

    # The matrix: E error-based, B boolean-based, T time-based, - not found;
    # n/a where the database has no such context.
    available = {db: {k for k in endpoints(args.oob) if not (k.startswith("dquote/") and db not in ("mysql", "mariadb", "sqlite"))}
                 for db in dbs}
    lines = ["| endpoint | " + " | ".join(dbs) + " |", "|---|" + "---|" * len(dbs)]
    mismatches = []
    for ep in endpoints(args.oob):
        row = []
        for db in dbs:
            if ep not in available[db]:
                row.append("n/a")
                continue
            got = cell(results[db].get(ep))
            want = wanted(db, ep)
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
