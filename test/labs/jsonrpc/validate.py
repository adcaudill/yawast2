#!/usr/bin/env python3
"""Scans the lab's JSON-RPC services (at once) and checks the findings:
exactly the expected ones, each at its endpoint (and, for injection, its
method's parameter), nothing on the fixed services, and that yawast never
called notes.delete, nor notes.add below --level intrusive. The app's scan
needs Chrome or Chromium (reports.lookup is learned in the browser). Pass
yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.error, urllib.request

TOKEN = ["--header", "Authorization: Bearer lab-token"]
APP = "recon.root,discovery.crawl,discovery.render,http.jsonrpc,inject.sqli,inject.path-traversal,inject.cmdi"
APP_VULN = {(9765, r, "/rpc", "") for r in ("http.jsonrpc.discovery-exposed", "http.jsonrpc.unauthenticated",
                                             "http.jsonrpc.fake-token-accepted", "http.jsonrpc.error-details",
                                             "http.jsonrpc.cors", "http.jsonrpc.batch-unlimited")} | {
    (9765, "inject.sqli", "/rpc", "notes.search.query"), (9765, "inject.sqli", "/rpc", "reports.lookup.term"),
    (9765, "inject.path-traversal", "/rpc", "docs.read.path"), (9765, "inject.cmdi", "/rpc", "net.lookup.host")}
SCANS = [  # name, URL, arguments, expected findings: (port, rule, path, parameter)
    ("geth (admin, debug, CORS *)", "http://127.0.0.1:9761/", ["--checks", "http.jsonrpc"],
     {(9761, "http.jsonrpc.privileged-exposed", "/", ""), (9761, "http.jsonrpc.cors", "/", "")}),
    ("geth-fixed (eth, net, web3)", "http://127.0.0.1:9762/", ["--checks", "http.jsonrpc"], set()),
    ("aria2 (no secret)", "http://127.0.0.1:9763/", ["--checks", "http.jsonrpc"],
     {(9763, "http.jsonrpc.privileged-exposed", "/jsonrpc", ""), (9763, "http.jsonrpc.cors", "/jsonrpc", "")}),
    ("aria2-fixed (--rpc-secret)", "http://127.0.0.1:9764/", ["--checks", "http.jsonrpc"], set()),
    ("transmission (no password)", "http://127.0.0.1:9767/", ["--checks", "http.jsonrpc"],
     {(9767, "http.jsonrpc.privileged-exposed", "/transmission/rpc", "")}),
    ("transmission-fixed (a password)", "http://127.0.0.1:9768/", ["--checks", "http.jsonrpc"], set()),
    ("app", "http://127.0.0.1:9765/", ["--checks", APP] + TOKEN, APP_VULN),
    ("app-fixed, token", "http://127.0.0.1:9766/", ["--checks", APP] + TOKEN, set()),
    ("app-fixed, no token", "http://127.0.0.1:9766/", ["--checks", APP], set()),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
d = tempfile.mkdtemp()


def ready(url):
    for _ in range(90):
        try:
            urllib.request.urlopen(url, timeout=5)
            return
        except urllib.error.HTTPError:
            return
        except OSError:
            time.sleep(1)
    raise SystemExit(f"nothing answers at {url}")


def run(name, url, args):
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    p = subprocess.Popen([yawast, "scan", url, *args, "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return p, out


def compare(name, url, out, want):
    rep = json.load(open(out))
    got = set()
    for f in rep["findings"]:
        if f["rule_id"].startswith(("http.jsonrpc", "inject.")):
            hostport, _, path = f["location"]["url"].split("://", 1)[1].partition("/")
            got.add((int(hostport.rsplit(":", 1)[1]), f["rule_id"], "/" + path.split("?")[0], f["location"].get("parameter", "")))
    print(f"{name} ({url}):")
    good = True
    for g in sorted(got | want):
        mark = "" if g in got and g in want else ("   <-- MISSING" if g in want else "   <-- UNEXPECTED")
        good = good and not mark
        print(f"  {g[1]} {g[2]} {g[3]}{mark}")
    if not got and not want:
        print("  (none, as expected)")
    return good


def calls(port):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/calls", timeout=10) as r:
        return json.load(r)


for port in (9761, 9762, 9763, 9764, 9765, 9766, 9767, 9768):
    ready(f"http://127.0.0.1:{port}/")
ok = True
procs = [(name, url, want, *run(name, url, args)) for name, url, args, want in SCANS]
for name, url, want, p, out in procs:
    p.wait()
    ok = compare(name, url, out, want) and ok
for port in (9765, 9766):
    c = calls(port)
    bad = c["notes.delete"] or c["notes.add"]
    ok = ok and not bad
    print(f"{port} calls: {c}{'   <-- A DESTRUCTIVE OR WRITE METHOD WAS CALLED' if bad else ''}")

# At --level intrusive, notes.add is tested; notes.delete still never runs.
p, out = run("app intrusive", "http://127.0.0.1:9765/", ["--level", "intrusive", "--checks", "http.jsonrpc,inject.sqli"] + TOKEN)
p.wait()
c = calls(9765)
good = 0 < c["notes.add"] <= 25 and c["notes.delete"] == 0  # a write method's budget: 25 records
ok = ok and good
print(f"9765 at intrusive, calls: {c}{'' if good else '   <-- UNEXPECTED (notes.add should be tested, at most 25 times; notes.delete never)'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
