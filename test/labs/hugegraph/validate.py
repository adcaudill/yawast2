#!/usr/bin/env python3
"""Scans the lab's four HugeGraph servers (at once) with apps.hugegraph and
apps.hugegraph-jwt and checks: 1.2.0 and 1.7.0, without authentication,
report CVE-2024-27348 (certain: the sandbox refused a system property,
then allowed it once the script renamed its thread); 1.3.0 with
authentication on reports CVE-2024-43441 (an admin JWT signed with the
default secret listed /graphs); 1.7.0 with it on, nothing; and the
vulnerable servers' Gremlin threads kept their names. Pass yawast's path
as the first argument, or have it on PATH."""
import gzip, json, os, shutil, subprocess, sys, tempfile, time, urllib.request

RULE, JWT = "app.hugegraph.cve-2024-27348", "app.hugegraph.cve-2024-43441"
SCANS = [  # name, URL, authentication on, expected {rule: confidence}
    ("1.2.0", "http://127.0.0.1:9781/", False, {RULE: "certain"}),
    ("1.7.0", "http://127.0.0.1:9782/", False, {RULE: "certain"}),
    ("1.3.0, authentication on", "http://127.0.0.1:9783/", True, {JWT: "certain"}),
    ("1.7.0, authentication on", "http://127.0.0.1:9784/", True, {}),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")


def answers(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return b"hugegraph" in r.read()
    except urllib.error.HTTPError as e:
        return e.code == 401  # authentication on: up
    except OSError:
        return False


def gremlin(url, script):
    body = json.dumps({"gremlin": script, "bindings": {}, "language": "gremlin-groovy", "aliases": {}}).encode()
    req = urllib.request.Request(url + "gremlin", data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        b = r.read()
    if b[:2] == b"\x1f\x8b":  # HugeGraph gzips whatever the request asks
        b = gzip.decompress(b)
    return json.loads(b)["result"]["data"][0]


def thread_name(url):
    return gremlin(url, "Thread.currentThread().getName()")


def ready(url, auth):
    """The REST API answers before Gremlin does: wait for a query (or, with
    authentication on, for the API's refusal)."""
    if auth:
        return answers(url)
    try:
        return gremlin(url, "1+1") == 2
    except Exception:
        return False


for _ in range(120):  # HugeGraph initializes its store on first start
    if all(ready(u, auth) for _, u, auth, _ in SCANS):
        break
    time.sleep(3)

d = tempfile.mkdtemp()
procs = []
for name, url, auth, want in SCANS:
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, "--checks", "recon.root,apps.huge*", "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, url, auth, want, p, out))
ok = True
for name, url, auth, want, p, out in procs:
    p.wait()
    rep = json.load(open(out))
    print(f"{name}:")
    got = {f["rule_id"]: f["confidence"] for f in rep["findings"] if f["rule_id"].startswith("app.hugegraph")}
    for r in sorted(set(got) | set(want)):
        mark = "" if got.get(r) == want.get(r) else f"   <-- want {want.get(r, 'nothing')}"
        ok = ok and not mark
        print(f"  {r} {got.get(r, '-')}{mark}")
    if not auth:
        names = {thread_name(url).rsplit("-", 1)[0] for _ in range(12)}
        good = names == {"gremlin-server-exec"}
        ok = ok and good
        print(f"  Gremlin thread names: {sorted(names)}{'' if good else '   <-- a renamed thread was left'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
