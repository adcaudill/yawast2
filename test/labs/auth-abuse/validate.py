#!/usr/bin/env python3
"""Scans both of the lab's sites (at once) at --level intrusive, registering
an account on each, and checks the findings: the six this lab is for, all
on the vulnerable site and none on the fixed one. Needs Chrome or Chromium,
and takes about four minutes. Pass yawast's path as the first argument, or
have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile

RULES = {"auth.lockout.race", "auth.lockout.header-bypass", "auth.password-reset.token-race",
         "auth.password-reset.no-rate-limit", "auth.user-enum.registration", "auth.registration.unverified-sign-in"}
yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
d = tempfile.mkdtemp()
procs = {}
for port in (9641, 9642):
    cfg = os.path.join(d, f"{port}.yaml")
    with open(cfg, "w") as f:
        f.write(f"""target: http://127.0.0.1:{port}/
auth:
  inbox:
    address: scan@lab.test
    pop3: {{host: 127.0.0.1, port: 9644, user: scan, password: Scan-mail-12345, tls: none}}
  register: {{count: 1}}
""")
    procs[port] = subprocess.Popen([yawast, "scan", "--config", cfg, "--level", "intrusive", "--checks",
                                    "auth.login,auth.password-reset,auth.lockout,auth.account-lifecycle",
                                    "--format", "json", "--output", os.path.join(d, f"{port}.json")],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
ok = True
for port, want in ((9641, RULES), (9642, set())):
    procs[port].wait()
    rep = json.load(open(os.path.join(d, f"{port}.json")))
    got = {f["rule_id"] for f in rep["findings"]} & RULES
    print(f"{port} {'vulnerable' if want else 'fixed'}:")
    for r in sorted(RULES):
        mark = "" if (r in got) == (r in want) else "   <-- UNEXPECTED"
        ok = ok and not mark
        print(f"  {r}: {'reported' if r in got else '-'}{mark}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
