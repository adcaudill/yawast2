#!/usr/bin/env python3
"""Checks http.smuggling.h2 against the lab: H2.CL, certain, on Varnish
6.6.0 (CVE-2021-36740), and nothing on 6.6.1. Both scans run at once, at
--level dangerous (each takes about a minute: the timing probes wait 12s).
Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
d = tempfile.mkdtemp()
want = {9611: ("Varnish 6.6.0", "H2.CL"), 9612: ("Varnish 6.6.1", None)}
procs = {p: subprocess.Popen([yawast, "scan", f"https://localhost:{p}/", "--level", "dangerous", "--checks",
                              "recon.root,http.http2,http.http2-headers,http.smuggling.h2", "--format", "json",
                              "--output", os.path.join(d, f"{p}.json")],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for p in want}
ok = True
for p, (name, tech) in want.items():
    procs[p].wait()
    rep = json.load(open(os.path.join(d, f"{p}.json")))
    got = sorted((f["evidence"]["data"].get("technique"), f["confidence"])
                 for f in rep["findings"] if f["rule_id"] == "http.smuggling")
    exp = [(tech, "certain")] if tech else []
    ok = ok and got == exp
    print(f"{p} {name}: {got or 'nothing'}{'' if got == exp else f'   <-- UNEXPECTED (wanted {exp or None})'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
