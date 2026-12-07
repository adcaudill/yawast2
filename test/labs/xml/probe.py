#!/usr/bin/env python3
"""Scans the XML lab with yawast (inject.xml and inject.xxe) and reports, for
each stack, which cases were found and how, compared with expected.json.

    python3 probe.py [yawast] [--only python,php] [--out DIR] [--write-expected]

Letters: I XInclude, S XSLT, M XML markup parsed, R XML parse error, X XPath
error, B XPath condition, E XXE, - not found.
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

STACKS = {"python": 8961, "php": 8962, "java": 8963}
HERE = os.path.dirname(os.path.abspath(__file__))
CASES = ["xpath", "xmlinj", "xinclude", "xslt", "xsltdoc", "xxe"]
MODES = ["error", "errors", "generic", "safe"]
LETTER = {("inject.xinclude", "file included"): "I", ("inject.xslt", "evaluation"): "S", ("inject.xml", "markup parsed"): "M",
          ("inject.xml", "parse error"): "R", ("inject.xpath", "error"): "X", ("inject.xpath", "condition"): "B"}


def ready(stack):
    for _ in range(100):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{STACKS[stack]}/{stack}/ready", timeout=5) as r:
                if r.status == 200:
                    return True
        except Exception:  # noqa: BLE001 - not up yet
            time.sleep(3)
    return False


def scan(yawast, stack, out_dir):
    out = os.path.join(out_dir, f"{stack}.json")
    subprocess.run([yawast, "scan", f"http://127.0.0.1:{STACKS[stack]}/{stack}/", "--level", "intrusive",
                    "--checks", "recon.root,discovery.crawl,discovery.openapi,inject.xml,inject.xxe",
                    "--format", "json", "-o", out], check=False, capture_output=True)
    with open(out) as f:
        report = json.load(f)
    got = {}
    for f in report.get("findings", []):
        path = f["location"]["url"].split(f"/{stack}/", 1)[1].split("?", 1)[0]
        letter = "E" if f["rule_id"] == "inject.xxe" else \
            LETTER.get((f["rule_id"], f.get("evidence", {}).get("data", {}).get("technique")), "?")
        got[path] = "".join(sorted(set(got.get(path, "") + letter)))  # every check's result
    return stack, got


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--only", default="")
    ap.add_argument("--out", default="")
    ap.add_argument("--write-expected", action="store_true")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    stacks = [s for s in STACKS if not args.only or s in args.only.split(",")]
    for s in stacks:
        if not ready(s):
            sys.exit(f"{s} isn't ready (docker compose up -d --build)")
    out_dir = args.out or tempfile.mkdtemp(prefix="xml-lab-")
    os.makedirs(out_dir, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(len(stacks)) as pool:
        results = dict(pool.map(lambda s: scan(args.yawast, s, out_dir), stacks))
    path = os.path.join(HERE, "expected.json")
    expected = {}
    if os.path.exists(path) and not args.write_expected:
        with open(path) as f:
            expected = json.load(f)
    lines = ["| case | " + " | ".join(stacks) + " |", "|---|" + "---|" * len(stacks)]
    mismatches, record = [], {}
    for c in CASES:
        for m in MODES:
            k = f"{c}/{m}"
            row = []
            for s in stacks:
                g = results[s].get(k, "-")
                record.setdefault(s, {})[k] = {"want": [g]}
                want = expected.get(s, {}).get(k, {}).get("want")
                mark = ""
                if want is not None and g not in want:
                    mark = " ⚠"
                    mismatches.append(f"{s} {k}: got {g}, expected {want}")
                row.append(g + mark)
            lines.append(f"| {k} | " + " | ".join(row) + " |")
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
