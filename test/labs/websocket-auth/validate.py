#!/usr/bin/env python3
"""Scans both of the lab's sites (at once), signed in as alice, and checks
the rules this lab is for: each on its socket of the vulnerable site, none
on the fixed one. Needs Chrome or Chromium (the page opens the sockets).
Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile

RULES = {"auth.websocket.fake-credential": "/ws/feed", "auth.websocket.unauthenticated": "/ws/inbox",
         "http.websocket.token-in-url": "/ws/feed", "http.websocket.secret-field": "/ws/notify",
         "auth.session.websocket-after-sign-out": "/ws/notify"}
yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
d = tempfile.mkdtemp()
env = dict(os.environ, YAWAST_LOGIN_PASSWORD="lab-password-123")
procs = {p: subprocess.Popen([yawast, "scan", f"http://127.0.0.1:{p}/", "--login-user", "alice@example.com", "--login-url",
                              f"http://127.0.0.1:{p}/login", "--checks", "recon.root,auth.login,discovery.crawl,http.websocket,auth.sessions",
                              "--format", "json", "--output", os.path.join(d, f"{p}.json")],
                             env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for p in (9671, 9672)}
ok = True
for port, want in ((9671, True), (9672, False)):
    procs[port].wait()
    rep = json.load(open(os.path.join(d, f"{port}.json")))
    got = {}
    for f in rep["findings"]:
        if f["rule_id"] in RULES:
            path = f["location"]["url"].split(str(port), 1)[1].split("?")[0]
            got.setdefault(f["rule_id"], set()).add(path)
            if "access_token=" in f["location"]["url"] and "-masked" not in f["location"]["url"]:
                ok = False
                print(f"  a token unmasked in {f['rule_id']}'s location")
    print(f"{port} {'vulnerable' if want else 'fixed'}:")
    for r, path in sorted(RULES.items()):
        found = sorted(got.get(r, set()))
        good = found == [path] if want else not found
        ok = ok and good
        print(f"  {r}: {' '.join(found) or '-'}{'' if good else '   <-- UNEXPECTED'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
