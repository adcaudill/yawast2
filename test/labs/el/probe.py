#!/usr/bin/env python3
"""Scans the expression language lab with yawast and reports which cases
inject.ssti found, and how, compared with expected.json.

    python3 probe.py [yawast] [--out DIR] [--write-expected]

Letters: S template expression (inject.ssti), V expression evaluated, E the
engine's parse error, T a Thread.sleep delay (inject.el), - not found.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

BASE = "http://127.0.0.1:8951/el/"
HERE = os.path.dirname(os.path.abspath(__file__))
CASES = ["spel-expr", "spel-template", "jakarta-template", "ognl-expr", "ognl-struts", "mvel-expr", "jexl-expr"]
MODES = ["error", "errors", "generic", "blind", "safe"]
LETTER = {"evaluation": "V", "error": "E", "delay": "T"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--out", default="")
    ap.add_argument("--write-expected", action="store_true")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    for _ in range(100):
        try:
            with urllib.request.urlopen(BASE + "ready", timeout=5) as r:
                if r.status == 200:
                    break
        except Exception:  # noqa: BLE001 - not up yet
            time.sleep(3)
    else:
        sys.exit("the lab isn't ready (docker compose up -d --build)")
    out_dir = args.out or tempfile.mkdtemp(prefix="el-lab-")
    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, "report.json")
    subprocess.run([args.yawast, "scan", BASE, "--level", "intrusive", "--time-delay", "2s",
                    "--checks", "recon.root,discovery.crawl,inject.ssti", "--format", "json", "-o", out],
                   check=False, capture_output=True)
    with open(out) as f:
        report = json.load(f)
    got = {}
    for f in report.get("findings", []):
        path = f["location"]["url"].split("/el/", 1)[1].split("?", 1)[0]
        if f["rule_id"] == "inject.ssti":
            got[path] = "S"
        elif f["rule_id"] == "inject.el":
            got[path] = LETTER.get(f.get("evidence", {}).get("data", {}).get("technique"), "?")
    path = os.path.join(HERE, "expected.json")
    expected = {}
    if os.path.exists(path) and not args.write_expected:
        with open(path) as f:
            expected = json.load(f)
    lines = ["| case | " + " | ".join(MODES) + " |", "|---|" + "---|" * len(MODES)]
    mismatches, record = [], {}
    for c in CASES:
        row = []
        for m in MODES:
            k = f"{c}/{m}"
            g = got.get(k, "-")
            record[k] = {"want": [g]}
            want = expected.get(k, {}).get("want")
            mark = ""
            if want is not None and g not in want:
                mark = " ⚠"
                mismatches.append(f"{k}: got {g}, expected {want}")
            row.append(g + mark)
        lines.append(f"| {c} | " + " | ".join(row) + " |")
    print("\n".join(lines))
    print(f"\nreport in {out}")
    if args.write_expected:
        with open(path, "w") as f:
            json.dump(record, f, indent=1)
        print(f"wrote {path}: add a gap note to every '-' that should be found")
    for m in mismatches:
        print("UNEXPECTED: " + m)
    sys.exit(1 if mismatches else 0)


if __name__ == "__main__":
    main()
