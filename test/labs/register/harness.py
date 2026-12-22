#!/usr/bin/env python3
"""Full authenticated scans of the register lab's apps, compared with what
was verified before: a regression check for the scanner.

    ./harness.py run APP [--yawast PATH] [--out DIR]   scan APP and compare
    ./harness.py run all ...                            every app, one after another
    ./harness.py accept APP REPORT                      record REPORT's findings as APP's expected
    ./harness.py list                                   the apps

`run` starts the app's containers (setup.sh must have set the lab up once),
takes a snapshot of its data (scans/APP.py), scans it with configs/APP.yaml
at the intrusive level, takes the snapshot again, and compares the report
with expected/APP.json. It prints:

  - expected findings the scan didn't report (a regression in reach or a
    check: the run fails);
  - findings not expected (to verify by hand; a new high or critical fails
    the run, the rest are listed);
  - what the scan changed in the app's data (the snapshots' difference);
  - the requests, the time, and the routes that refused requests.

A finding is known by its rule and its path, with IDs and the scan's own
names generalized: /users/12/edit is /users/{n}/edit, and a book the scan
named ywabcdefgh is /books/{scan}. Findings that come and go between runs
(a race the server sometimes wins) are marked "optional" in the expected
file: their absence isn't a regression.

`accept` writes a report's findings as the app's expected ones; review the
report first: everything in it is taken as verified.
"""
import argparse, difflib, json, os, re, subprocess, sys, time
from pathlib import Path

LAB = Path(__file__).resolve().parent
REPO = LAB.parents[2]

# Each app: its compose services, the URL that answers once it's up.
APPS = {
    "bookstack": (["mariadb", "bookstack"], "http://127.0.0.1:9016/login"),
    "flarum": (["mariadb", "flarum"], "http://127.0.0.1:9028/"),
    "gitea": (["gitea"], "http://127.0.0.1:8998/user/login"),
    "joomla": (["mariadb", "joomla"], "http://127.0.0.1:9019/"),
    "keycloak": (["keycloak"], "http://127.0.0.1:9022/realms/lab/"),
    "mattermost": (["mmdb", "mattermost"], "http://127.0.0.1:9023/api/v4/system/ping"),
    "nextcloud": (["nextcloud"], "http://127.0.0.1:9025/login"),
    "openproject": (["openproject"], "http://127.0.0.1:9026/login"),
    "paperless": (["paperlessredis", "paperless"], "http://127.0.0.1:9027/accounts/login/"),
    "redmine": (["postgres", "redmine"], "http://127.0.0.1:9017/"),
    "wikijs": (["wikidb", "wikijs"], "http://127.0.0.1:9024/"),
    "wordpress": (["mariadb", "wordpress", "wpcli"], "http://127.0.0.1:9018/"),
}

# Paths: numbers and the scan's own names (its markers, yw + letters, and
# its accounts, scan+...) generalized; the query dropped.
_number = re.compile(r"(?<=/)\d+(?=/|$)")
_scan = re.compile(r"(?<=/)[^/]*(?:yw[a-z0-9]{6,}|scan\+|yawast-[a-z0-9]{6,})[^/]*")
# A reset key's user part (django-allauth's /reset/key/UID-set-password/).
_key = re.compile(r"(?<=/)[0-9a-z]+(?=-set-password(?:/|$))")
# A link's token in a path (Nextcloud's /lostpassword/set/TOKEN/user).
_token = re.compile(r"(?<=/)(?=[A-Za-z0-9_-]*[0-9])(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{16,}(?=/|$)")


def key(f):
    loc = f.get("location", {}).get("url", "")
    path = re.sub(r"^https?://[^/]+", "", loc).split("?")[0] or "/"
    path = _key.sub("{key}", _token.sub("{token}", _scan.sub("{scan}", _number.sub("{n}", path))))
    return f["rule_id"] + " " + path


def compose(*args):
    return subprocess.run(["docker", "compose", *args], cwd=LAB, capture_output=True, text=True)


def wait_up(url, timeout=600):
    end = time.time() + timeout
    while time.time() < end:
        r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "5", url], capture_output=True, text=True)
        if r.stdout.strip() and r.stdout.strip()[0] in "23":
            return True
        time.sleep(5)
    return False


def snapshot(app):
    r = subprocess.run([sys.executable, str(LAB / "scans" / f"{app}.py"), "snapshot"], cwd=LAB, capture_output=True, text=True)
    return r.stdout.splitlines()


def load_expected(app):
    p = LAB / "expected" / f"{app}.json"
    return json.loads(p.read_text()) if p.exists() else {"findings": []}


def run(app, yawast, out):
    services, ready = APPS[app]
    print(f"== {app}")
    compose("up", "-d", *services)
    if not wait_up(ready):
        print(f"   {app} didn't come up at {ready}")
        return False
    before = snapshot(app)
    report, trace, log = out / f"{app}.json", out / f"{app}-trace.jsonl", out / f"{app}.log"
    start = time.time()
    with open(log, "w") as lf:
        subprocess.run([yawast, "scan", "--config", str(LAB / "configs" / f"{app}.yaml"), "--level", "intrusive",
                        "--enable", "inject.dom.browser", "--trace", str(trace), "--format", "json", "--output", str(report)],
                       stdout=lf, stderr=subprocess.STDOUT)
    took = time.time() - start
    after = snapshot(app)
    if not report.exists():
        print(f"   no report; see {log}")
        return False
    rep = json.loads(report.read_text())
    got = {}
    for f in rep.get("findings", []):
        got.setdefault(key(f), f)
    exp = load_expected(app)["findings"]
    missing = [e for e in exp if e["key"] not in got and not e.get("optional")]
    known = {e["key"] for e in exp}
    new = [f for k, f in sorted(got.items()) if k not in known]
    stats = rep.get("stats", {})
    print(f"   {stats.get('requests', 0)} requests in {took / 60:.1f} minutes; {len(got)} findings ({len(exp)} expected)")
    for r in stats.get("throttled_routes", []) or []:
        print(f"   refused as too many: {r}")
    for e in missing:
        print(f"   MISSING  {e['severity']:8} {e['key']}")
    for f in new:
        print(f"   NEW      {f['severity']:8} {key(f)}")
    changed = [l for l in difflib.unified_diff(before, after, lineterm="", n=0) if l[:1] in "+-" and l[:3] not in ("+++", "---")]
    for l in changed[:40]:
        print(f"   data {l}")
    if len(changed) > 40:
        print(f"   data ... {len(changed) - 40} more lines")
    bad = missing or [f for f in new if f["severity"] in ("high", "critical")]
    print(f"   {'FAIL' if bad else 'ok'}")
    return not bad


def accept(app, report):
    rep = json.loads(Path(report).read_text())
    old = {e["key"]: e for e in load_expected(app)["findings"]}
    out = {}
    for f in rep.get("findings", []):
        k = key(f)
        out[k] = {"key": k, "severity": f["severity"], "optional": old.get(k, {}).get("optional", False)}
    p = LAB / "expected" / f"{app}.json"
    p.write_text(json.dumps({"app": app, "findings": sorted(out.values(), key=lambda e: e["key"])}, indent=2) + "\n")
    print(f"wrote {len(out)} findings to {p.relative_to(REPO)}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("app", choices=[*APPS, "all"])
    r.add_argument("--yawast", default=str(REPO / "yawast"), help="the yawast binary (default: ./yawast in the repository)")
    r.add_argument("--out", default=str(LAB / "out"), help="where reports, traces, and logs go")
    a = sub.add_parser("accept")
    a.add_argument("app", choices=list(APPS))
    a.add_argument("report")
    sub.add_parser("list")
    args = ap.parse_args()
    if args.cmd == "list":
        print("\n".join(APPS))
        return 0
    if args.cmd == "accept":
        accept(args.app, args.report)
        return 0
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    if not os.access(args.yawast, os.X_OK):
        print(f"no yawast binary at {args.yawast}: go build -o yawast ./cmd/yawast")
        return 2
    apps = list(APPS) if args.app == "all" else [args.app]
    ok = True
    for app in apps:
        ok = run(app, args.yawast, out) and ok
        if len(apps) > 1:
            compose("stop", *APPS[app][0])
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
