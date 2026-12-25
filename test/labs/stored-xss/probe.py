#!/usr/bin/env python3
"""Scans each application in the lab with yawast (inject.xss.stored, at
--level intrusive) and compares what's found with expected.json: for each
finding, the input, the page it's shown on, and the context. Recreate the
lab first (stored test content stays):

    docker compose -f test/labs/stored-xss/compose.yaml down -v
    docker compose -f test/labs/stored-xss/compose.yaml up -d --build
    python3 test/labs/stored-xss/setup.py
    python3 test/labs/stored-xss/probe.py path/to/yawast [--write-expected]
"""
import argparse, json, os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))


# name: (target, extra arguments, environment)
TARGETS = {
    "app": ("http://127.0.0.1:8661/", ["--checks", "recon.root,discovery.*,inject.xss.stored"], {}),
    "helpdesk": ("http://127.0.0.1:8666/", ["--login-user", "customer", "--login-user2", "agent", "--login-url", "http://127.0.0.1:8666/login",
                 "--checks", "recon.root,auth.login,discovery.*,inject.sqli.second-order,inject.xss.stored,inject.stored-later"],
                 {"YAWAST_LOGIN_PASSWORD": "customer-pass-1", "YAWAST_LOGIN_PASSWORD2": "agent-pass-1"}),
    "wackopicko": ("http://127.0.0.1:8662/", ["--login-user", "scanner1", "--login-url", "http://127.0.0.1:8662/users/login.php"],
                   {"YAWAST_LOGIN_PASSWORD": "scanner1"}),
    "dvwa": ("http://127.0.0.1:8663/vulnerabilities/xss_s/", ["--login-user", "admin", "--login-url", "http://127.0.0.1:8663/login.php"],
             {"YAWAST_LOGIN_PASSWORD": "password"}),
    "gogs": ("http://127.0.0.1:8664/", ["--login-user", "labowner", "--login-url", "http://127.0.0.1:8664/user/login"],
             {"YAWAST_LOGIN_PASSWORD": "lab-owner-pass"}),
    # MantisBT asks for the username, then the password, on two pages.
    "mantis": ("http://127.0.0.1:8665/", ["--login-user", "administrator", "--login-url", "http://127.0.0.1:8665/login_page.php"],
               {"YAWAST_LOGIN_PASSWORD": "root"}),
}
DEFAULT_CHECKS = "recon.root,auth.login,discovery.crawl,inject.xss.stored"


def scan(yawast, name, out):
    target, extra, env = TARGETS[name]
    if "--checks" not in extra:
        extra = extra + ["--checks", DEFAULT_CHECKS]
    subprocess.run([yawast, "scan", target, "--level", "intrusive", *extra, "--format", "json", "-o", out],
                   check=False, capture_output=True, env={**os.environ, **env})
    with open(out) as f:
        report = json.load(f)
    got = []
    for fd in report.get("findings", []):
        d = fd["evidence"].get("data", {})
        src = re.sub(r"^https?://[^/]+", "", fd["location"]["url"]).split("?")[0]
        if fd["rule_id"] == "inject.sqli.second-order":
            used = re.sub(r"^https?://[^/]+", "", d.get("used_at", "")).split("?")[0]
            got.append(f'{src} {fd["location"]["parameter"]} -> {used} (second-order SQL injection)')
        if fd["rule_id"] != "inject.xss.stored":
            continue
        shown = re.sub(r"^https?://[^/]+", "", d.get("shown_at", "")).split("?")[0]
        shown = re.sub(r"^/articles/\d+$", "/articles/<n>", shown)  # a record of its own each time
        got.append(f'{src} {fd["location"]["parameter"]} -> {shown} ({d.get("context")}; seen by {d.get("seen_by")})')
    return sorted(got), report.get("stats", {}).get("requests")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("yawast", nargs="?", default=shutil.which("yawast"))
    ap.add_argument("--out", default=tempfile.mkdtemp(prefix="stored-xss-"))
    ap.add_argument("--only", nargs="*", default=list(TARGETS))
    ap.add_argument("--write-expected", action="store_true")
    args = ap.parse_args()
    if not args.yawast:
        sys.exit("yawast not found (pass its path)")
    os.makedirs(args.out, exist_ok=True)
    path = os.path.join(HERE, "expected.json")
    expected = json.load(open(path)) if os.path.exists(path) else {}
    ok = True
    for name in args.only:
        got, requests = scan(args.yawast, name, os.path.join(args.out, name + ".json"))
        if args.write_expected:
            expected[name] = got
        want = expected.get(name, [])
        flag = "" if got == want else "   <-- UNEXPECTED"
        ok = ok and not flag
        print(f"{name} ({requests} requests){flag}")
        for g in got:
            print("   " + g + ("" if g in want else "   (new)"))
        for w in want:
            if w not in got:
                print("   MISSING: " + w)
    if args.write_expected:
        with open(path, "w") as f:
            json.dump(expected, f, indent=2, sort_keys=True)
            f.write("\n")
    print("reports in", args.out)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
