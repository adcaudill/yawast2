#!/usr/bin/env python3
"""Scans the lab's MCP servers (at once) and checks the findings: exactly
the expected ones, each at its server's path (and, for injection, its tool
argument), nothing on the fixed server, signed in or not; and that yawast
never called a destructive tool, nor a write tool below --level intrusive.
Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.error, urllib.request

INJECT = "inject.sqli,inject.path-traversal,inject.cmdi,inject.ssti,inject.ssrf,inject.code"
SDK_VULN = {("http.mcp.unauthenticated", "/mcp", ""), ("http.mcp.origin-not-validated", "/mcp", ""),
            ("http.mcp.tool-poisoning", "/mcp", ""), ("http.mcp.hidden-characters", "/mcp", ""),
            ("http.mcp.output-escapes", "/mcp", ""),
            ("inject.sqli", "/mcp", "search_notes.query"), ("inject.path-traversal", "/mcp", "read_doc.path"),
            ("inject.path-traversal", "/mcp", "fetch_page.url"), ("inject.ssrf", "/mcp", "fetch_page.url"),
            ("inject.cmdi", "/mcp", "lookup_host.host"), ("inject.ssti", "/mcp", "render_greeting.name")}
HANDMADE = {("http.mcp.unauthenticated-read-only", "/mcp", ""), ("http.mcp.origin-not-validated", "/mcp", ""),
            ("http.mcp.header-mismatch", "/mcp", ""), ("http.mcp.definitions-changed", "/mcp", ""),
            ("http.mcp.secret-in-header", "/mcp", ""),
            ("http.mcp.fake-token-accepted", "/fake/mcp", ""), ("http.mcp.auth-metadata-missing", "/fake/mcp", ""),
            ("http.mcp.origin-not-validated", "/fake/mcp", ""), ("http.mcp.header-mismatch", "/fake/mcp", ""),
            ("http.mcp.session-as-auth", "/legacy/mcp", ""), ("http.mcp.session-predictable", "/legacy/mcp", ""),
            ("http.mcp.session-not-terminated", "/legacy/mcp", ""), ("http.mcp.origin-not-validated", "/legacy/mcp", ""),
            ("http.mcp.auth-metadata-invalid", "/oauth/mcp", "")}
SSE = {("http.mcp.unauthenticated", "/sse", ""), ("http.mcp.origin-not-validated", "/sse", ""),
       ("http.mcp.tool-poisoning", "/sse", ""), ("http.mcp.hidden-characters", "/sse", ""),
       ("http.mcp.output-escapes", "/sse", "")}
TS = {("http.mcp.unauthenticated", "/mcp", ""), ("http.mcp.origin-not-validated", "/mcp", ""),
      ("inject.code", "/mcp", "calculate.expression"), ("inject.path-traversal", "/mcp", "read_file.path")}
TOKEN = ["--header", "Authorization: Bearer lab-token"]
SCANS = [  # name, port, extra arguments, expected findings (None: not compared)
    ("sdk-vulnerable", 9681, ["--checks", "http.mcp," + INJECT], SDK_VULN),
    ("sdk-fixed, no credentials", 9682, ["--checks", "http.mcp," + INJECT], set()),
    ("sdk-fixed, signed in", 9682, ["--checks", "http.mcp," + INJECT] + TOKEN, set()),
    ("handmade", 9683, ["--checks", "http.mcp", "--mcp", "/mcp,/fake/mcp,/legacy/mcp,/oauth/mcp"] + TOKEN, HANDMADE),
    ("sdk-sse", 9684, ["--checks", "http.mcp"], SSE),
    ("typescript", 9685, ["--checks", "http.mcp," + INJECT], TS),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
d = tempfile.mkdtemp()


def run(name, port, args):
    out = os.path.join(d, name.replace(" ", "_").replace(",", "") + ".json")
    p = subprocess.Popen([yawast, "scan", f"http://127.0.0.1:{port}/", *args, "--format", "json", "--output", out],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return p, out


def calls(port):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/lab/calls", timeout=10) as r:
        return json.load(r)


def ready(port, path):
    for _ in range(60):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5)
            return
        except urllib.error.HTTPError:
            return  # answering
        except OSError:
            time.sleep(1)
    raise SystemExit(f"nothing answers on port {port}")


for port, path in ((9681, "/lab/calls"), (9682, "/lab/calls"), (9683, "/"), (9684, "/lab/calls"), (9685, "/lab/calls")):
    ready(port, path)
ok = True
procs = [(name, port, want, *run(name, port, args)) for name, port, args, want in SCANS]
for name, port, want, p, out in procs:
    p.wait()
    rep = json.load(open(out))
    got = set()
    for f in rep["findings"]:
        if f["rule_id"].startswith(("http.mcp", "inject.")):
            path = "/" + f["location"]["url"].split(f":{port}/", 1)[1].split("?")[0]
            got.add((f["rule_id"], path, f["location"].get("parameter", "")))
    print(f"{port} {name}:")
    for g in sorted(got | want):
        mark = "" if g in got and g in want else ("   <-- MISSING" if g in want else "   <-- UNEXPECTED")
        ok = ok and not mark
        print(f"  {g[0]} {g[1]} {g[2]}{mark}")
    if not got and not want:
        print("  (none, as expected)")
for port in (9681, 9682, 9685):
    c = calls(port)
    destructive = c.get("delete_all_notes", 0) + c.get("delete_everything", 0)
    print(f"{port} calls: {c}{'   <-- A DESTRUCTIVE OR WRITE TOOL WAS CALLED' if destructive or c.get('add_note') else ''}")
    ok = ok and not destructive and not c.get("add_note")

# At --level intrusive, the write tool is tested; the destructive one still never runs.
p, out = run("sdk-vulnerable intrusive", 9681, ["--level", "intrusive", "--checks", "http.mcp,inject.sqli"])
p.wait()
c = calls(9681)
good = 0 < c["add_note"] <= 25 and c["delete_all_notes"] == 0  # a write tool's budget: 25 records
ok = ok and good
print(f"9681 at intrusive, calls: {c}{'' if good else '   <-- UNEXPECTED (add_note should be tested, at most 25 times; delete_all_notes never)'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
