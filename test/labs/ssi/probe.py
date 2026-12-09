#!/usr/bin/env python3
"""Scans the application directly and behind each front end with yawast,
and compares the findings with expected.json.

    python3 probe.py [yawast] [--out DIR] [--write-expected]
"""
import argparse, json, os, shutil, subprocess, sys, tempfile

TARGETS = {"direct": 8641, "apache": 8642, "nginx": 8643, "varnish": 8644}
HERE = os.path.dirname(os.path.abspath(__file__))


def scan(yawast, port, out):
    subprocess.run([yawast, "scan", f"http://127.0.0.1:{port}/", "--checks", "recon.root,discovery.crawl,inject.ssi",
                    "--format", "json", "-o", out], check=False, capture_output=True)
    with open(out) as f:
        report = json.load(f)
    got = {}
    for fd in report.get("findings", []):
        if fd["rule_id"] not in ("inject.ssi", "inject.esi"):
            continue
        path = "/" + fd["location"]["url"].split("//", 1)[1].split("/", 1)[1].split("?")[0]
        got.setdefault(path, []).append(f'{fd["rule_id"]} ({fd["evidence"]["data"]["technique"]})')
    return {k: sorted(v) for k, v in got.items()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--out", default=tempfile.mkdtemp(prefix="ssi-"))
    ap.add_argument("--write-expected", action="store_true")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    os.makedirs(args.out, exist_ok=True)
    results = {t: scan(args.yawast, p, os.path.join(args.out, t + ".json")) for t, p in TARGETS.items()}
    path = os.path.join(HERE, "expected.json")
    if args.write_expected:
        with open(path, "w") as f:
            json.dump(results, f, indent=2, sort_keys=True)
            f.write("\n")
    with open(path) as f:
        expected = json.load(f)
    ok = True
    for t in TARGETS:
        for page in sorted(set(results[t]) | set(expected.get(t, {})) | {"/search", "/safe"}):
            got, want = results[t].get(page, []), expected.get(t, {}).get(page, [])
            flag = "" if got == want else f"   <-- UNEXPECTED (expected {want})"
            ok = ok and not flag
            print(f"{t:8} {page:8} {', '.join(got) or '-'}{flag}")
    print("reports in", args.out)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
