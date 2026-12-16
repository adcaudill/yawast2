#!/usr/bin/env python3
"""Checks auth.idle-timeout against the lab with a one-minute idle period:
the app that ends sessions after 30 seconds idle isn't reported, and the
one whose sessions never end is. Both scans run at once (each waits about
a minute and a half). Needs Chrome or Chromium (the sign-in is a form).
Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
d = tempfile.mkdtemp()
procs = {}
for port in (9601, 9602):
    base = f"http://127.0.0.1:{port}"
    procs[port] = subprocess.Popen([yawast, "scan", base + "/", "--login-url", base + "/login", "--login-user", "alice",
                                    "--login-password", "lab-password", "--checks", "auth.login,auth.idle-timeout",
                                    "--enable", "auth.idle-timeout", "--idle-timeout", "1m", "--format", "json",
                                    "--output", os.path.join(d, f"{port}.json")],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
ok = True
for port, want in ((9601, False), (9602, True)):
    procs[port].wait()
    rep = json.load(open(os.path.join(d, f"{port}.json")))
    got = any(f["rule_id"] == "auth.session.idle-timeout" for f in rep["findings"])
    ok = ok and got == want
    print(f"{port} {'never ends' if want else 'ends after 30s'}: reported {got}{'' if got == want else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
