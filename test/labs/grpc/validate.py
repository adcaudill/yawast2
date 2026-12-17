#!/usr/bin/env python3
"""Scans the lab's gRPC services (at once) and checks the findings: exactly
the expected ones, each at its service (and, for injection, its method's
field), nothing on the fixed server with the token or without, and that
yawast never called a destructive method, nor a write below --level
intrusive. The gRPC-Web scans need Chrome or Chromium (the page's call is
learned in the browser). Pass yawast's path as the first argument, or have
it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.error, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
INJECT = "inject.sqli,inject.path-traversal,inject.cmdi,inject.ssrf"
TOKEN = ["--header", "Authorization: Bearer lab-token"]
PROTO = ["--grpc-proto", os.path.join(HERE, "lab.proto")]
WEB = "recon.root,discovery.crawl,discovery.render,http.grpc,inject.sqli"
# Expected findings: (port, rule, path, field). Findings of a scan that
# reaches two services are under each one's port.
GRPC_VULN = {(9791, "http.grpc.reflection", "/", ""), (9791, "http.grpc.plaintext", "/", ""),
             (9791, "http.grpc.admin-exposed", "/", ""), (9791, "http.grpc.unauthenticated", "/", ""),
             (9791, "http.grpc.fake-token-accepted", "/", ""), (9791, "http.grpc.error-details", "/", "")}
VULN = GRPC_VULN | {
    (9791, "inject.sqli", "/lab.v1.NotesService/SearchNotes", "SearchNotes.query"),
    (9791, "inject.path-traversal", "/lab.v1.NotesService/ReadAttachment", "ReadAttachment.path"),
    (9791, "inject.path-traversal", "/lab.v1.NotesService/FetchPreview", "FetchPreview.url"),
    (9791, "inject.ssrf", "/lab.v1.NotesService/FetchPreview", "FetchPreview.url"),
    (9791, "inject.cmdi", "/lab.v1.NotesService/PingHost", "PingHost.host")}
GRPC_GO = {(9797, "http.grpc.reflection", "/", ""), (9797, "http.grpc.plaintext", "/", ""), (9797, "http.grpc.admin-exposed", "/", ""),
           (9797, "http.grpc.unauthenticated", "/", "")}
GO = GRPC_GO | {(9797, "inject.path-traversal", "/lab.files.v1.FileService/ReadFile", "ReadFile.path")}
GATEWAY = GRPC_GO | {(9799, "http.grpc.gateway-exposed", "/", ""), (9799, "http.grpc.gateway-auth-bypass", "/", "")}
GRPC_WEB = {(9793, "http.grpc.unauthenticated-service", "/", ""), (9793, "http.grpc.web-cors", "/", ""),
            (9793, "inject.sqli", "/lab.search.v1.SearchService/Search", "Search.#1")}
SCANS = [  # name, URL, arguments, expected findings
    ("grpc-vulnerable", "http://127.0.0.1:9791/", ["--checks", "http.grpc," + INJECT] + TOKEN, VULN),
    ("grpc-fixed, no token", "https://127.0.0.1:9794/", ["--checks", "http.grpc," + INJECT] + PROTO, set()),
    ("grpc-fixed, token", "https://127.0.0.1:9794/", ["--checks", "http.grpc," + INJECT] + PROTO + TOKEN, set()),
    ("grpc-go", "http://127.0.0.1:9797/", ["--checks", "http.grpc," + INJECT], GO),
    ("grpc-gateway (with grpc-go's schema)", "http://127.0.0.1:9799/", ["--checks", "http.grpc", "--grpc", "127.0.0.1:9797"], GATEWAY),
    ("grpc-go, intrusive (limits held)", "http://127.0.0.1:9797/", ["--checks", "http.grpc", "--level", "intrusive"], GRPC_GO),
    ("limits, intrusive", "http://127.0.0.1:9800/", ["--checks", "http.grpc", "--level", "intrusive"],
     {(9800, "http.grpc.plaintext", "/", ""), (9800, "http.grpc.decompression-unlimited", "/", "")}),
    ("grpc-web", "http://127.0.0.1:9793/", ["--checks", WEB], GRPC_WEB),
    ("grpc-web-fixed", "http://127.0.0.1:9796/", ["--checks", WEB], {(9796, "http.grpc.unauthenticated-service", "/", "")}),
]
INTRUSIVE = GRPC_VULN | {(9791, "http.grpc.message-size-raised", "/", ""),
                         (9791, "inject.sqli", "/lab.v1.NotesService/SearchNotes", "SearchNotes.query")}

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
d = tempfile.mkdtemp()


def ready(url):
    for _ in range(60):
        try:
            urllib.request.urlopen(url, timeout=5)
            return
        except urllib.error.HTTPError:
            return
        except OSError:
            time.sleep(1)
    raise SystemExit(f"nothing answers at {url}")


def calls(port):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/calls", timeout=10) as r:
        return json.load(r)


def run(name, url, args):
    out = os.path.join(d, name.replace(" ", "_").replace(",", "") + ".json")
    p = subprocess.Popen([yawast, "scan", url, *args, "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return p, out


for u in ("http://127.0.0.1:9792/calls", "http://127.0.0.1:9795/calls", "http://127.0.0.1:9798/calls",
          "http://127.0.0.1:9793/", "http://127.0.0.1:9796/", "http://127.0.0.1:9799/"):
    ready(u)
def compare(name, url, out, want):
    rep = json.load(open(out))
    got = set()
    for f in rep["findings"]:
        if f["rule_id"].startswith(("http.grpc", "inject.")):
            hostport, _, path = f["location"]["url"].split("://", 1)[1].partition("/")
            got.add((int(hostport.rsplit(":", 1)[1]), f["rule_id"], "/" + path.split("?")[0], f["location"].get("parameter", "")))
    print(f"{name} ({url}):")
    good = True
    for g in sorted(got | want):
        mark = "" if g in got and g in want else ("   <-- MISSING" if g in want else "   <-- UNEXPECTED")
        good = good and not mark
        print(f"  {g[0]} {g[1]} {g[2]} {g[3]}{mark}")
    if not got and not want:
        print("  (none, as expected)")
    return good


ok = True
procs = [(name, url, want, *run(name, url, args)) for name, url, args, want in SCANS]
for name, url, want, p, out in procs:
    p.wait()
    ok = compare(name, url, out, want) and ok
for port, writes, destructive in ((9792, "CreateNote", "DeleteNote"), (9795, "CreateNote", "DeleteNote"), (9798, None, "RemoveFile")):
    c = calls(port)
    bad = c.get(destructive, 0) or (writes and c.get(writes, 0))
    print(f"{port} calls: {c}{'   <-- A DESTRUCTIVE OR WRITE METHOD WAS CALLED' if bad else ''}")
    ok = ok and not bad

# At --level intrusive, the write method is tested; the destructive one still never runs.
p, out = run("grpc-vulnerable intrusive", "http://127.0.0.1:9791/", ["--level", "intrusive", "--checks", "http.grpc,inject.sqli"] + TOKEN)
p.wait()
ok = compare("grpc-vulnerable, intrusive (64 MiB taken)", "http://127.0.0.1:9791/", out, INTRUSIVE) and ok
c = calls(9792)
good = 0 < c["CreateNote"] <= 25 and c["DeleteNote"] == 0  # a write method's budget: 25 records
ok = ok and good
print(f"9791 at intrusive, calls: {c}{'' if good else '   <-- UNEXPECTED (CreateNote should be tested, at most 25 times; DeleteNote never)'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
