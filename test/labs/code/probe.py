#!/usr/bin/env python3
"""Scans the five languages with yawast (intrusive, for the delays) and
compares what each page is reported as with expected.json.

    python3 probe.py [yawast] [--out DIR] [--write-expected]
"""
import argparse, json, os, shutil, subprocess, sys, tempfile

LANGS = {"php": 8621, "python": 8622, "ruby": 8623, "perl": 8624, "node": 8625}
HERE = os.path.dirname(os.path.abspath(__file__))


def scan(yawast, port, out):
    subprocess.run([yawast, "scan", f"http://127.0.0.1:{port}/", "--level", "intrusive", "--time-delay", "2s",
                    "--checks", "recon.root,discovery.crawl,inject.code", "--format", "json", "-o", out],
                   check=False, capture_output=True)
    with open(out) as f:
        report = json.load(f)
    got = {}
    for fd in report.get("findings", []):
        if fd["rule_id"] != "inject.code":
            continue
        d = fd["evidence"].get("data", {})
        path = "/" + fd["location"]["url"].split("//", 1)[1].split("/", 1)[1].split("?")[0]
        got[path] = f'{d.get("language")}: {d.get("technique")} ({d.get("context")})'
    return got


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--out", default=tempfile.mkdtemp(prefix="code-"))
    ap.add_argument("--write-expected", action="store_true")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    os.makedirs(args.out, exist_ok=True)
    results = {l: scan(args.yawast, p, os.path.join(args.out, l + ".json")) for l, p in LANGS.items()}
    path = os.path.join(HERE, "expected.json")
    if args.write_expected:
        with open(path, "w") as f:
            json.dump(results, f, indent=2, sort_keys=True)
            f.write("\n")
    with open(path) as f:
        expected = json.load(f)
    ok = True
    for l in LANGS:
        for page in sorted(set(results[l]) | set(expected.get(l, {}))):
            got, want = results[l].get(page, "-"), expected.get(l, {}).get(page, "-")
            flag = "" if got == want else f"   <-- UNEXPECTED (expected {want})"
            ok = ok and not flag
            print(f"{l:7} {page:8} {got}{flag}")
    print("reports in", args.out)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
