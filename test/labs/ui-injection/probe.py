#!/usr/bin/env python3
"""Scans the four engines with yawast and compares what each page is
reported as with expected.json.

    python3 probe.py [yawast] [--out DIR] [--write-expected]
"""
import argparse, json, os, shutil, subprocess, sys, tempfile

ENGINES = {"flask": 8611, "express": 8612, "gotmpl": 8613, "php": 8614}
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
        path = fd["location"]["url"].split("//", 1)[1].split("/", 1)[1].split("?")[0]
        got["/" + path] = f'{fd["rule_id"]} ({fd["evidence"].get("data", {}).get("context", "")})'
    return got


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--out", default=tempfile.mkdtemp(prefix="ui-injection-"))
    ap.add_argument("--write-expected", action="store_true")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    os.makedirs(args.out, exist_ok=True)
    results = {e: scan(args.yawast, p, os.path.join(args.out, e + ".json")) for e, p in ENGINES.items()}
    path = os.path.join(HERE, "expected.json")
    if args.write_expected:
        with open(path, "w") as f:
            json.dump(results, f, indent=2, sort_keys=True)
            f.write("\n")
    with open(path) as f:
        expected = json.load(f)
    ok = True
    for e in ENGINES:
        for page in sorted(set(results[e]) | set(expected.get(e, {}))):
            got, want = results[e].get(page, "-"), expected.get(e, {}).get(page, "-")
            flag = "" if got == want else f"   <-- UNEXPECTED (expected {want})"
            ok = ok and not flag
            print(f"{e:8} {page:11} {got}{flag}")
    print("reports in", args.out)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
