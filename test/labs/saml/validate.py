#!/usr/bin/env python3
"""Scans each of the lab's service providers (at once) with auth.saml,
signing in through the lab IdP as alice@lab.test, and checks each reports
its one flaw, exactly, and the python3-saml one nothing; and that the
forgeries reached every service provider (its /stats). Needs Chrome or
Chromium. Pass yawast's path as the first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, urllib.request

SPS = [  # name, port, the rules expected, the fewest posts its ACS must get
    ("nosig", 9732, {"auth.saml.signature-not-verified"}, 4),
    ("keyinfo", 9733, {"auth.saml.untrusted-key"}, 6),
    ("xsw", 9734, {"auth.saml.signature-wrapping"}, 4),
    ("comment", 9735, {"auth.saml.comment-truncation"}, 8),
    ("replay", 9736, {"auth.saml.replay"}, 8),
    ("fixed (python3-saml)", 9737, set(), 8),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
d = tempfile.mkdtemp()
env = dict(os.environ, YAWAST_LOGIN_PASSWORD="alice-pass")


def stats(port):
    return json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/stats", timeout=10))


before = {port: stats(port)["acs_posts"] for _, port, _, _ in SPS}
procs = []
for name, port, want, posts in SPS:
    out = os.path.join(d, f"{port}.json")
    p = subprocess.Popen([yawast, "scan", f"http://127.0.0.1:{port}/", "--checks", "recon.root,auth.login,auth.saml",
                          "--level", "intrusive", "--login-user", "alice@lab.test", "--login-url", f"http://127.0.0.1:{port}/login",
                          "--format", "json", "--output", out], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append((name, port, want, posts, p, out))
ok = True
for name, port, want, posts, p, out in procs:
    p.wait()
    rep = json.load(open(out))
    print(f"{name} (:{port}):")
    got = {f["rule_id"] for f in rep["findings"] if f["rule_id"].startswith("auth.saml")}
    for r in sorted(got | want):
        mark = "" if r in got and r in want else ("   <-- MISSING" if r in want else "   <-- UNEXPECTED")
        ok = ok and not mark
        print(f"  {r}{mark}")
    notes = [n for c in rep["checks"] if c["id"] == "auth.saml" for n in (c.get("notes") or [])]
    for n in notes:
        print(f"  note: {n}   <-- UNEXPECTED")
        ok = False
    sent = stats(port)["acs_posts"] - before[port]
    good = sent >= posts
    ok = ok and good
    print(f"  responses posted to the ACS: {sent}{'' if good else f'   <-- want at least {posts}'}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
