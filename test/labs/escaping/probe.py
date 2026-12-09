#!/usr/bin/env python3
"""Scans each application's pages with yawast (inject.xss) and compares what
each page is reported as with expected.json; prints the requests the scan
sent.

    python3 probe.py [yawast] [--out DIR] [--write-expected]
"""
import argparse, json, os, shutil, subprocess, sys, tempfile

APPS = {"php": 8651, "flask": 8652, "express": 8653}
HERE = os.path.dirname(os.path.abspath(__file__))


def scan(yawast, port, out):
    subprocess.run([yawast, "scan", f"http://127.0.0.1:{port}/", "--checks", "recon.root,discovery.crawl,inject.xss",
                    "--format", "json", "-o", out], check=False, capture_output=True)
    with open(out) as f:
        report = json.load(f)
    got = {}
    for fd in report.get("findings", []):
        if not fd["rule_id"].startswith("inject."):
            continue
        d = fd["evidence"].get("data", {})
        path = "/" + fd["location"]["url"].split("//", 1)[1].split("/", 1)[1].split("?")[0]
        what = f'{fd["rule_id"]} ({d.get("context", "")}'
        if d.get("technique"):
            what += ", " + d["technique"]
        got[path] = what + ")"
    return got, report.get("stats", {}).get("requests")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--out", default=tempfile.mkdtemp(prefix="escaping-"))
    ap.add_argument("--write-expected", action="store_true")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    os.makedirs(args.out, exist_ok=True)
    results, requests = {}, {}
    for a, p in APPS.items():
        results[a], requests[a] = scan(args.yawast, p, os.path.join(args.out, a + ".json"))
    path = os.path.join(HERE, "expected.json")
    if args.write_expected:
        with open(path, "w") as f:
            json.dump(results, f, indent=2, sort_keys=True)
            f.write("\n")
    with open(path) as f:
        expected = json.load(f)
    ok = True
    for a in APPS:
        for page in sorted(set(results[a]) | set(expected.get(a, {}))):
            got, want = results[a].get(page, "-"), expected.get(a, {}).get(page, "-")
            flag = "" if got == want else f"   <-- UNEXPECTED (expected {want})"
            ok = ok and not flag
            print(f"{a:8} {page:22} {got}{flag}")
        print(f"{a:8} requests: {requests[a]}")
    print("reports in", args.out)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
