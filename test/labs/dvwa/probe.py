#!/usr/bin/env python3
"""Scans DVWA at each security level with yawast (every check, signed in,
--level intrusive, the browser DOM check enabled) and compares what's found
with expected.json: for each finding under /vulnerabilities/ (and the API),
the module, the rule, and the input. Site-wide findings (headers, cookies,
files) aren't compared. Recreate the lab first: a scan leaves test content,
and a lost password would sign the next scan out.

    docker compose -f test/labs/dvwa/compose.yaml down -v
    docker compose -f test/labs/dvwa/compose.yaml up -d
    python3 test/labs/dvwa/setup.py
    python3 test/labs/dvwa/probe.py path/to/yawast [--write-expected]

The four scans run at once and take about 20 minutes. --reports DIR
compares reports already written there (low.json, medium.json, ...).
"""
import argparse, concurrent.futures, json, os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
LEVELS = {"low": 8671, "medium": 8672, "high": 8673, "impossible": 8674}


def scan(yawast, level, out):
    port = LEVELS[level]
    base = f"http://127.0.0.1:{port}"
    subprocess.run([yawast, "scan", base + "/", "--level", "intrusive", "--enable", "inject.dom.browser",
                    "--login-user", "admin", "--login-url", base + "/login.php",
                    "--exclude-url", "/security.php", "--exclude-url", "/setup.php",
                    "--format", "json", "-o", out],
                   check=False, capture_output=True, env={**os.environ, "YAWAST_LOGIN_PASSWORD": "password"})


def summarize(path):
    with open(path) as f:
        report = json.load(f)
    got = set()
    for fd in report.get("findings", []):
        url = re.sub(r"^https?://[^/]+", "", fd["location"]["url"]).split("?")[0]
        m = re.match(r"/vulnerabilities/([^/]+)", url)
        if not m:
            continue
        loc = fd["location"]
        what = f'{loc.get("parameter_in", "")}:{loc.get("parameter", "")}'.strip(":")
        got.add(f'{m.group(1)} {fd["rule_id"]} {what}'.strip())
    notes = []
    for c in report.get("checks", []):
        for n in c.get("notes") or []:
            if "session was lost" in n or "did not succeed" in n:
                notes.append(f'{c["id"]}: {n}')
    return sorted(got), report.get("stats", {}).get("requests"), notes


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--reports", help="compare the reports in this directory instead of scanning")
    ap.add_argument("--only", nargs="*", default=list(LEVELS))
    ap.add_argument("--write-expected", action="store_true")
    args = ap.parse_args()
    out = args.reports or tempfile.mkdtemp(prefix="dvwa-")
    if not args.reports:
        if not args.yawast:
            sys.exit("yawast not found (pass its path)")
        with concurrent.futures.ThreadPoolExecutor(len(args.only)) as pool:
            list(pool.map(lambda lv: scan(args.yawast, lv, os.path.join(out, lv + ".json")), args.only))
    path = os.path.join(HERE, "expected.json")
    expected = json.load(open(path)) if os.path.exists(path) else {}
    ok = True
    for level in args.only:
        got, requests, notes = summarize(os.path.join(out, level + ".json"))
        if args.write_expected:
            expected[level] = got
        want = expected.get(level, [])
        flag = "" if got == want and not notes else "   <-- UNEXPECTED"
        ok = ok and not flag
        print(f"{level} ({requests} requests){flag}")
        for n in notes:
            print("   NOTE: " + n)
        for g in got:
            print("   " + g + ("" if g in want else "   (new)"))
        for w in want:
            if w not in got:
                print("   MISSING: " + w)
    if args.write_expected:
        with open(path, "w") as f:
            json.dump(expected, f, indent=2, sort_keys=True)
            f.write("\n")
    print(f"reports: {out}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
