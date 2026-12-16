#!/usr/bin/env python3
"""Scans the lab's three sites at --level dangerous (at once) and checks
inject.prototype-pollution.server: found on both vulnerable ones (by the
cors middleware's exposedHeaders on Express 4.21, by "json spaces" on
Express 4.17), not on the fixed one; and each put back after (no header
named, JSON compact). Pass yawast's path as the first argument, or have it
on PATH."""
import json, os, shutil, subprocess, sys, tempfile, urllib.request

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
d = tempfile.mkdtemp()
want = {9651: "Access-Control-Expose-Headers", 9652: None, 9653: "indented by seven spaces"}
procs = {p: subprocess.Popen([yawast, "scan", f"http://127.0.0.1:{p}/", "--level", "dangerous", "--format", "json",
                              "--output", os.path.join(d, f"{p}.json")],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for p in want}
ok = True
for p, how in want.items():
    procs[p].wait()
    rep = json.load(open(os.path.join(d, f"{p}.json")))
    fs = [f for f in rep["findings"] if f["rule_id"] == "inject.prototype-pollution.server"]
    got = fs[0]["evidence"]["data"]["how"] if fs else None
    good = (how is None and not fs) or (how is not None and len(fs) == 1 and how in got)
    req = urllib.request.Request(f"http://127.0.0.1:{p}/api/status", headers={"Origin": "https://x.test"})
    with urllib.request.urlopen(req) as r:
        body, exposed = r.read().decode(), r.headers.get("Access-Control-Expose-Headers")
    put_back = "\n" not in body and not exposed
    ok = ok and good and put_back
    print(f"{p}: {'found' if fs else 'nothing'}{'' if good else '   <-- UNEXPECTED'}; "
          f"after: {'as before' if put_back else 'STILL POLLUTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
