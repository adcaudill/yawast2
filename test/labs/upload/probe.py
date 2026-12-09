#!/usr/bin/env python3
"""Scans each upload server with yawast (intrusive) and compares the
findings per form with expected.json.

    python3 probe.py [yawast] [--out DIR] [--write-expected]

Recreate the containers first (docker compose up -d --force-recreate) to
start without earlier test files.
"""
import argparse, json, os, shutil, subprocess, sys, tempfile

SERVERS = {"php-docker": 8631, "php-debian": 8632, "php-legacy": 8633, "node": 8634, "tomcat": 8635}
HERE = os.path.dirname(os.path.abspath(__file__))


def scan(yawast, port, out):
    subprocess.run([yawast, "scan", f"http://127.0.0.1:{port}/", "--level", "intrusive",
                    "--checks", "recon.root,discovery.crawl,http.upload", "--format", "json", "-o", out],
                   check=False, capture_output=True)
    with open(out) as f:
        report = json.load(f)
    got = {}
    for fd in report.get("findings", []):
        if not fd["rule_id"].startswith("http.upload"):
            continue
        d = fd["evidence"].get("data", {})
        path = "/" + fd["location"]["url"].split("//", 1)[1].split("/", 1)[1].split("?")[0]
        what = fd["rule_id"].removeprefix("http.upload.")
        if d.get("language"):
            what += f' ({d["language"]} {d["extension"]})'
        elif d.get("content_type"):
            what += f' ({d["content_type"].split(";")[0]})'
        got.setdefault(path, []).append(what)
    return {k: sorted(v) for k, v in got.items()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--out", default=tempfile.mkdtemp(prefix="upload-"))
    ap.add_argument("--write-expected", action="store_true")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    os.makedirs(args.out, exist_ok=True)
    results = {s: scan(args.yawast, p, os.path.join(args.out, s + ".json")) for s, p in SERVERS.items()}
    path = os.path.join(HERE, "expected.json")
    if args.write_expected:
        with open(path, "w") as f:
            json.dump(results, f, indent=2, sort_keys=True)
            f.write("\n")
    with open(path) as f:
        expected = json.load(f)
    ok = True
    for s in SERVERS:
        for form in sorted(set(results[s]) | set(expected.get(s, {}))):
            got, want = results[s].get(form, []), expected.get(s, {}).get(form, [])
            flag = "" if got == want else f"   <-- UNEXPECTED (expected {want})"
            ok = ok and not flag
            print(f"{s:10} {form:16} {', '.join(got) or '-'}{flag}")
    print("reports in", args.out)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
