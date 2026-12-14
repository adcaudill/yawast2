#!/usr/bin/env python3
"""Scans the lab with yawast's CORS and URL checks and compares what each
service's endpoints got with expected.json.

    python3 probe.py [yawast] [--out DIR] [--write-expected]

CORS (http.cors): Express's cors package, Flask-CORS, and nginx, over HTTP
and HTTPS, scanned as localhost so subdomain origins (*.localhost) exist.
Each endpoint's cell is what was allowed with credentials: A any origin,
N null, P a prefix look-alike, S a suffix look-alike, U a subdomain
look-alike under another domain, C the site's name followed by a
character browsers accept in host names, X its dots unescaped
(http.cors.origin-reflected), D any
subdomain (http.cors.subdomain-trusted), H the site over
http:// (http.cors.http-origin-trusted), - nothing.

URLs (http.urls): PHP and Tomcat, signed out, and PHP signed in through a
GET form and through a sign-in that redirects with the password: each
finding as rule, path, parameter, kind, and confidence.

Exits non-zero when a result differs from expected.json.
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
import ssl

HERE = os.path.dirname(os.path.abspath(__file__))
CORS = {  # service: (port, scheme)
    "express http": (8401, "http"), "express https": (8402, "https"),
    "flask http": (8403, "http"), "flask https": (8404, "https"),
    "nginx http": (8405, "http"), "nginx https": (8406, "https"),
}
ENDPOINTS = ["reflect", "null", "suffix", "prefix", "unanchored", "boundary", "not-a-dot", "subdomains", "any-scheme", "exact",
             "no-credentials"]
LETTER = {"any origin": "A", "null origin": "N",
          "the site's name followed by another domain (an allow-list checked by prefix)": "P",
          "another domain ending in the site's (an allow-list checked by suffix)": "S",
          "a subdomain's name followed by another domain (a subdomain pattern not anchored at the end)": "U",
          "any subdomain": "D", "the site over http://": "H"}
URL_SCANS = {  # name: (target, extra arguments)
    "php": ("http://localhost:8407/", []),
    "tomcat rewrite": ("http://localhost:8408/rewrite/", []),
    "tomcat cookies": ("http://localhost:8408/cookies/", []),
    "php signed in (GET form)": ("http://localhost:8407/", ["--login-url", "http://localhost:8407/login-get.php"]),
    "php signed in (redirect)": ("http://localhost:8407/", ["--login-url", "http://localhost:8407/login-redirect.php"]),
}
LOGIN = ["--login-user", "alice", "--login-password", "Lab-Password-1"]


def wait_ready(url, timeout=300):
    ctx = ssl._create_unverified_context()  # noqa: S323 - the lab's self-signed certificate
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=10, context=ctx) as r:  # noqa: S310 - the lab
                if r.status == 200:
                    return True
        except Exception:  # noqa: BLE001 - not up yet
            pass
        time.sleep(2)
    return False


def run(yawast, target, checks, out, extra=()):
    subprocess.run([yawast, "scan", target, "--checks", checks, "--format", "json", "-o", out, *extra],
                   check=False, capture_output=True)
    with open(out) as f:
        return json.load(f)


def scan_cors(yawast, name, out_dir):
    port, scheme = CORS[name]
    report = run(yawast, f"{scheme}://localhost:{port}/", "recon.root,discovery.crawl,http.cors",
                 os.path.join(out_dir, name.replace(" ", "-") + ".json"))
    cells = {}
    for f in report.get("findings", []):
        if not f["rule_id"].startswith("http.cors.") or f["rule_id"] == "http.cors.wildcard":
            continue
        path = f["location"]["url"].split(str(port), 1)[1].strip("/")
        allowed = f.get("evidence", {}).get("data", {}).get("allowed", "")
        letter = LETTER.get(allowed, "?")
        if allowed.startswith("the site's name followed by \""):
            letter = "C"
        elif allowed.startswith("the site's name with a letter for the dot"):
            letter = "X"
        cells[path] = "".join(sorted(cells.get(path, "") + letter))
    return name, cells


def scan_urls(yawast, name, out_dir):
    target, extra = URL_SCANS[name]
    checks = "recon.root,discovery.crawl,http.urls"
    if extra:
        checks = "recon.root,auth.login,discovery.crawl,http.urls"
        extra = extra + LOGIN
    report = run(yawast, target, checks, os.path.join(out_dir, name.replace(" ", "-") + ".json"), extra)
    rows = set()
    for f in report.get("findings", []):
        if f["rule_id"] not in ("auth.password.in-url", "auth.session.in-url", "http.content.sensitive-url"):
            continue
        loc, data = f["location"], f.get("evidence", {}).get("data", {})
        path = "/" + loc["url"].split("/", 3)[3]
        rows.add(f'{f["rule_id"]} {path} {loc.get("parameter", "")} ({data.get("kind") or data.get("found_by", "")}, '
                 f'{f.get("confidence", "")})')
    return name, sorted(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--out", default="")
    ap.add_argument("--write-expected", action="store_true", help="record these results as expected.json")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    for url in ["http://localhost:8401/", "http://localhost:8403/", "https://localhost:8406/", "http://localhost:8407/",
                "http://localhost:8408/rewrite/"]:
        if not wait_ready(url):
            sys.exit(f"{url} isn't ready (docker compose up -d --build)")
    out_dir = args.out or tempfile.mkdtemp(prefix="urls-lab-")
    os.makedirs(out_dir, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        cors = dict(pool.map(lambda n: scan_cors(args.yawast, n, out_dir), CORS))
        urls = dict(pool.map(lambda n: scan_urls(args.yawast, n, out_dir), URL_SCANS))
    got = {"cors": {n: {e: cors[n].get(e, "-") for e in ENDPOINTS} for n in CORS}, "urls": urls}

    path = os.path.join(HERE, "expected.json")
    expected = {}
    if os.path.exists(path) and not args.write_expected:
        with open(path) as f:
            expected = json.load(f)
    mismatches = []

    # Endpoints a service doesn't have are always "-".
    lines = ["| endpoint | " + " | ".join(CORS) + " |", "|---|" + "---|" * len(CORS)]
    for e in ENDPOINTS:
        row = []
        for n in CORS:
            cell = got["cors"][n][e]
            want = expected.get("cors", {}).get(n, {}).get(e)
            if want is not None and cell != want:
                cell += f" ⚠ (expected {want})"
                mismatches.append(f"cors {n} /{e}: got {got['cors'][n][e]}, expected {want}")
            row.append(cell)
        lines.append(f"| /{e} | " + " | ".join(row) + " |")
    print("\n".join(lines))
    for n, rows in urls.items():
        print(f"\n{n}:")
        want = expected.get("urls", {}).get(n)
        for r in rows:
            print(("  " if want is None or r in want else "  ⚠ unexpected: ") + r)
            if want is not None and r not in want:
                mismatches.append(f"urls {n}: unexpected {r}")
        for r in want or []:
            if r not in rows:
                print("  ⚠ missing: " + r)
                mismatches.append(f"urls {n}: missing {r}")
    print(f"\nreports in {out_dir}")
    if args.write_expected:
        with open(path, "w") as f:
            json.dump(got, f, indent=1)
            f.write("\n")
        print(f"wrote {path}")
    for m in mismatches:
        print("UNEXPECTED: " + m)
    sys.exit(1 if mismatches else 0)


if __name__ == "__main__":
    main()
