#!/usr/bin/env python3
"""Scans the lab's mutual-TLS servers (at once) with its client certificate,
as PEM and as PKCS#12, and checks: the browser signs in and the crawl
reaches the search behind it (SQL injection found), through the scan's own
proxy for the browser; a gRPC server that wants the certificate is tested;
the server that takes any certificate is reported, the correct ones aren't;
and a scan without a certificate says one is needed. The certificates are
the compose's (./certs). Needs Chrome or Chromium. Pass yawast's path as the
first argument, or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
CERTS = os.path.join(HERE, "certs")
PEM = ["--client-cert", os.path.join(CERTS, "client.pem"), "--client-key", os.path.join(CERTS, "client.key")]
P12 = ["--client-cert", os.path.join(CERTS, "client.p12")]
LOGIN = ["--login-user", "alice", "--login-url", "https://127.0.0.1:9741/login"]
SCANS = [  # name, URL, arguments, expected findings (rule, path, parameter), the tls.client-auth value
    ("required, PEM, signed in", "https://127.0.0.1:9741/",
     ["--checks", "recon.root,auth.login,discovery.crawl,inject.sqli,tls.client-cert"] + PEM + LOGIN,
     {("inject.sqli", "/search", "q")}, "required"),
    ("required, PKCS#12, signed in", "https://127.0.0.1:9741/",
     ["--checks", "recon.root,auth.login,discovery.crawl,inject.sqli,tls.client-cert"] + P12 + LOGIN,
     {("inject.sqli", "/search", "q")}, "required"),
    ("broken (optional_no_ca)", "https://127.0.0.1:9742/", ["--checks", "recon.root,tls.client-cert"] + PEM,
     {("tls.client-cert.untrusted-accepted", "/", "")}, "required"),
    ("optional", "https://127.0.0.1:9743/", ["--checks", "recon.root,tls.client-cert"] + PEM, set(), "optional"),
    ("gRPC over mTLS", "https://127.0.0.1:9744/", ["--checks", "http.grpc,inject.sqli"] + PEM,
     {("http.grpc.reflection", "/", ""), ("http.grpc.error-details", "/", ""),
      ("inject.sqli", "/lab.mtls.v1.ItemService/SearchItems", "SearchItems.query")}, None),
]
NOTE = "the server requires a TLS client certificate, which the scan didn't have"

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
for _ in range(60):
    if os.path.exists(os.path.join(CERTS, "client.p12")):
        break
    time.sleep(1)
time.sleep(3)
d = tempfile.mkdtemp()
env = dict(os.environ, YAWAST_LOGIN_PASSWORD="lab-password-123", YAWAST_CLIENT_CERT_PASSWORD="lab-p12")


def run(name, url, args):
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    return subprocess.Popen([yawast, "scan", url, *args, "--format", "json", "--output", out], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL), out


ok = True
procs = [(name, url, want, auth, *run(name, url, args)) for name, url, args, want, auth in SCANS]
procs.append(("required, no certificate", "https://127.0.0.1:9741/", None, None,
              *run("required, no certificate", "https://127.0.0.1:9741/", ["--checks", "recon.root,tls.client-cert"])))
for name, url, want, auth, p, out in procs:
    p.wait()
    rep = json.load(open(out))
    print(f"{name} ({url}):")
    if want is None and auth is None:
        notes = [n for c in rep["checks"] for n in (c.get("notes") or [])]
        good = any(NOTE in n for n in notes)
        ok = ok and good
        print(f"  note: {'yes' if good else 'MISSING   <-- UNEXPECTED'}")
        continue
    got = set()
    for f in rep["findings"]:
        if f["rule_id"].startswith(("http.grpc", "inject.", "tls.client-cert")):
            path = "/" + f["location"]["url"].split("://", 1)[1].partition("/")[2].split("?")[0]
            got.add((f["rule_id"], path, f["location"].get("parameter", "")))
    for g in sorted(got | want):
        mark = "" if g in got and g in want else ("   <-- MISSING" if g in want else "   <-- UNEXPECTED")
        ok = ok and not mark
        print(f"  {g[0]} {g[1]} {g[2]}{mark}")
    if auth:
        seen = [o["value"] for o in rep.get("observations") or [] if o["kind"] == "tls.client-auth"]
        good = seen == [auth]
        ok = ok and good
        print(f"  client certificates: {seen}{'' if good else '   <-- UNEXPECTED, want ' + auth}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
