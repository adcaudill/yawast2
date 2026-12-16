#!/usr/bin/env python3
"""Scans both of the lab's APIs (at once), signed in with the bearer token,
and checks the rules this lab is for: all on the vulnerable API, none on
the fixed one. Pass yawast's path as the first argument, or have it on
PATH."""
import json, os, shutil, subprocess, sys, tempfile

RULES = {"auth.api.unauthenticated": "/api/v2/orders/1", "auth.api.fake-credential": "/api/v2/profile /api/v2/reports",
         "http.api.undocumented-field": "/api/v2/users/1", "http.api.old-version": "/api/v1/orders/1",
         "http.api.old-version-unauthenticated": "/api/v1/users/1"}
yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
d = tempfile.mkdtemp()
procs = {}
for port in (9661, 9662):
    cfg = os.path.join(d, f"{port}.yaml")
    with open(cfg, "w") as f:
        f.write(f"target: http://127.0.0.1:{port}/\nauth:\n  accounts:\n    - name: api\n      bearer: lab-token-123\n")
    procs[port] = subprocess.Popen([yawast, "scan", "--config", cfg, "--checks",
                                    "recon.root,auth.login,discovery.files,discovery.openapi,auth.api-access,http.api-spec",
                                    "--format", "json", "--output", os.path.join(d, f"{port}.json")],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
ok = True
for port, want in ((9661, True), (9662, False)):
    procs[port].wait()
    rep = json.load(open(os.path.join(d, f"{port}.json")))
    got = {}
    for f in rep["findings"]:
        if f["rule_id"] in RULES:
            got.setdefault(f["rule_id"], []).append(f["location"]["url"].split(str(port), 1)[1])
    print(f"{port} {'vulnerable' if want else 'fixed'}:")
    for r, paths in sorted(RULES.items()):
        found = " ".join(sorted(got.get(r, [])))
        good = found == paths if want else not found
        ok = ok and good
        print(f"  {r}: {found or '-'}{'' if good else '   <-- UNEXPECTED (wanted ' + (paths if want else 'none') + ')'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
