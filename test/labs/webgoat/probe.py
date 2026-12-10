#!/usr/bin/env python3
"""Scans WebGoat with yawast (every check, signed in as the account
setup.py registers, --level intrusive, the browser DOM check enabled) and
compares what's found with expected.json: each finding's path, rule, and
input. Site-wide findings (headers, cookies, CORS) aren't compared. An
entry starting "? " may be missing from a run.
Recreate the lab first (its data is in memory):

    docker compose -f test/labs/webgoat/compose.yaml down
    docker compose -f test/labs/webgoat/compose.yaml up -d
    python3 test/labs/webgoat/setup.py
    python3 test/labs/webgoat/probe.py path/to/yawast [--write-expected]

The scan takes about 20 minutes. --report FILE compares a report already
written.
"""
import argparse, json, os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = "http://127.0.0.1:8691/WebGoat"
SITE_WIDE = ("http.headers.", "http.cookies.", "http.cors.", "http.content.sri", "http.security-txt")


def scan(yawast, out):
    subprocess.run([yawast, "scan", BASE + "/", "--level", "intrusive", "--enable", "inject.dom.browser",
                    "--login-user", "yawastscan", "--login-url", BASE + "/login",
                    "--format", "json", "-o", out],
                   check=False, capture_output=True, env={**os.environ, "YAWAST_LOGIN_PASSWORD": "Scan-pass1"})


def summarize(path):
    with open(path) as f:
        report = json.load(f)
    got = set()
    for fd in report.get("findings", []):
        if fd["rule_id"].startswith(SITE_WIDE):
            continue
        loc = fd["location"]
        url = re.sub(r"^\w+://[^/]+", "", loc["url"]).split("?")[0]
        # A name the scan made up (a missing page's probe) is new each scan.
        url = re.sub(r"/yw[a-z0-9]{8,}(\.\w+)?$", r"/(random)\1", url)
        what = f'{loc.get("parameter_in", "")}:{loc.get("parameter", "")}'.strip(":")
        got.add(f'{url} {fd["rule_id"]} {what}'.strip())
    notes = []
    for c in report.get("checks", []):
        for n in c.get("notes") or []:
            if "session was lost" in n or "did not succeed" in n:
                notes.append(f'{c["id"]}: {n}')
    return sorted(got), report.get("stats", {}).get("requests"), notes


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--report", help="compare this report instead of scanning")
    ap.add_argument("--write-expected", action="store_true")
    args = ap.parse_args()
    report = args.report
    if not report:
        if not args.yawast:
            sys.exit("yawast not found (pass its path)")
        report = os.path.join(tempfile.mkdtemp(prefix="webgoat-"), "report.json")
        scan(args.yawast, report)
    got, requests, notes = summarize(report)
    path = os.path.join(HERE, "expected.json")
    expected = json.load(open(path)) if os.path.exists(path) else []
    if args.write_expected:
        with open(path, "w") as f:
            json.dump(got, f, indent=2)
            f.write("\n")
        expected = got
    # "? " marks a finding a run may miss (WebGoat's answers vary with its
    # lessons' state): reported if missing, not a failure.
    maybe = {w[2:] for w in expected if w.startswith("? ")}
    expected = [w[2:] if w.startswith("? ") else w for w in expected]
    ok = set(got) <= set(expected) and set(expected) - set(got) <= maybe and not notes
    print(f"webgoat ({requests} requests){'' if ok else '   <-- UNEXPECTED'}")
    for n in notes:
        print("   NOTE: " + n)
    for g in got:
        print("   " + g + ("" if g in expected else "   (new)"))
    for w in expected:
        if w not in got:
            print(("   missing (may be): " if w in maybe else "   MISSING: ") + w)
    print(f"report: {report}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
