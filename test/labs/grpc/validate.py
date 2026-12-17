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
VULN = {("http.grpc.reflection", "/", ""), ("http.grpc.plaintext", "/", ""), ("http.grpc.admin-exposed", "/", ""),
        ("http.grpc.unauthenticated", "/", ""), ("http.grpc.fake-token-accepted", "/", ""), ("http.grpc.error-details", "/", ""),
        ("inject.sqli", "/lab.v1.NotesService/SearchNotes", "SearchNotes.query"),
        ("inject.path-traversal", "/lab.v1.NotesService/ReadAttachment", "ReadAttachment.path"),
        ("inject.path-traversal", "/lab.v1.NotesService/FetchPreview", "FetchPreview.url"),
        ("inject.ssrf", "/lab.v1.NotesService/FetchPreview", "FetchPreview.url"),
        ("inject.cmdi", "/lab.v1.NotesService/PingHost", "PingHost.host")}
GO = {("http.grpc.reflection", "/", ""), ("http.grpc.plaintext", "/", ""), ("http.grpc.admin-exposed", "/", ""),
      ("http.grpc.unauthenticated-service", "/", ""), ("inject.path-traversal", "/lab.files.v1.FileService/ReadFile", "ReadFile.path")}
GRPC_WEB = {("http.grpc.unauthenticated-service", "/", ""), ("http.grpc.web-cors", "/", ""),
            ("inject.sqli", "/lab.search.v1.SearchService/Search", "Search.#1")}
SCANS = [  # name, URL, arguments, expected findings
    ("grpc-vulnerable", "http://127.0.0.1:9791/", ["--checks", "http.grpc," + INJECT] + TOKEN, VULN),
    ("grpc-fixed, no token", "https://127.0.0.1:9794/", ["--checks", "http.grpc," + INJECT] + PROTO, set()),
    ("grpc-fixed, token", "https://127.0.0.1:9794/", ["--checks", "http.grpc," + INJECT] + PROTO + TOKEN, set()),
    ("grpc-go", "http://127.0.0.1:9797/", ["--checks", "http.grpc," + INJECT], GO),
    ("grpc-web", "http://127.0.0.1:9793/", ["--checks", WEB], GRPC_WEB),
    ("grpc-web-fixed", "http://127.0.0.1:9796/", ["--checks", WEB], {("http.grpc.unauthenticated-service", "/", "")}),
]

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
          "http://127.0.0.1:9793/", "http://127.0.0.1:9796/"):
    ready(u)
ok = True
procs = [(name, url, want, *run(name, url, args)) for name, url, args, want in SCANS]
for name, url, want, p, out in procs:
    p.wait()
    rep = json.load(open(out))
    port = url.rsplit(":", 1)[1].strip("/")
    got = set()
    for f in rep["findings"]:
        if f["rule_id"].startswith(("http.grpc", "inject.")):
            path = "/" + f["location"]["url"].split(f":{port}", 1)[1].lstrip("/").split("?")[0]
            got.add((f["rule_id"], path, f["location"].get("parameter", "")))
    print(f"{name} ({url}):")
    for g in sorted(got | want):
        mark = "" if g in got and g in want else ("   <-- MISSING" if g in want else "   <-- UNEXPECTED")
        ok = ok and not mark
        print(f"  {g[0]} {g[1]} {g[2]}{mark}")
    if not got and not want:
        print("  (none, as expected)")
for port, writes, destructive in ((9792, "CreateNote", "DeleteNote"), (9795, "CreateNote", "DeleteNote"), (9798, None, "RemoveFile")):
    c = calls(port)
    bad = c.get(destructive, 0) or (writes and c.get(writes, 0))
    print(f"{port} calls: {c}{'   <-- A DESTRUCTIVE OR WRITE METHOD WAS CALLED' if bad else ''}")
    ok = ok and not bad

# At --level intrusive, the write method is tested; the destructive one still never runs.
p, out = run("grpc-vulnerable intrusive", "http://127.0.0.1:9791/", ["--level", "intrusive", "--checks", "http.grpc,inject.sqli"] + TOKEN)
p.wait()
c = calls(9792)
good = c["CreateNote"] > 0 and c["DeleteNote"] == 0
ok = ok and good
print(f"9791 at intrusive, calls: {c}{'' if good else '   <-- UNEXPECTED (CreateNote should be tested, DeleteNote never)'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
