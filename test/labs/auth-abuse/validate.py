#!/usr/bin/env python3
"""Scans the lab's seven sites (at once) at --level intrusive, registering an
account on each, and checks the rules this lab is for: each pair's on the
vulnerable site, none on the fixed one. Needs Chrome or Chromium; takes
about six minutes. Pass yawast's path as the first argument, or have it on
PATH."""
import json, os, shutil, subprocess, sys, tempfile

BASE = {"auth.lockout.race", "auth.lockout.header-bypass", "auth.password-reset.token-race",
        "auth.password-reset.no-rate-limit", "auth.user-enum.registration", "auth.registration.unverified-sign-in",
        "auth.login.open-redirect", "auth.email-change.unconfirmed", "auth.registration.case-duplicate",
        "auth.registration.email-markup"}
EMAILCODE = {"auth.email-code.no-limit", "auth.email-code.reusable", "auth.email-code.not-bound", "auth.email-code.superseded",
             "auth.email-code.in-response", "auth.mfa.other-way-in"}
LIMIT = {"auth.mfa.limit-bypass"}
TOTP = {"auth.totp.code-race", "auth.totp.recovery-race", "auth.totp.bypass", "auth.mfa.code-not-checked",
        "auth.mfa.other-account", "auth.mfa.change-before-code", "auth.mfa.other-way-in", "auth.mfa.trust-other-account",
        "auth.mfa.trust-kept", "auth.mfa.setup-no-reauth", "auth.mfa.sessions-kept", "auth.mfa.session-not-rotated",
        "auth.totp.setup-unverified", "auth.totp.old-recovery-codes", "auth.totp.no-lockout",
        "auth.totp.disable-without-reauth"}
MFA = "auth.login,auth.mfa-bypass,auth.totp"
# port: (what, the checks, register's extra, the rules, reported?)
SITES = {
    9641: ("vulnerable", "auth.login,auth.login-redirect,auth.password-reset,auth.lockout,auth.account-lifecycle", "", BASE, True),
    9642: ("fixed", "auth.login,auth.login-redirect,auth.password-reset,auth.lockout,auth.account-lifecycle", "", BASE, False),
    9645: ("vulnerable, emailed codes", "auth.login,auth.email-code", "", EMAILCODE, True),
    9646: ("fixed, emailed codes", "auth.login,auth.email-code", "", EMAILCODE | LIMIT, False),
    9647: ("vulnerable, authenticator app", MFA, ", totp: true", TOTP, True),
    9648: ("fixed, authenticator app", MFA, ", totp: true", TOTP | LIMIT, False),
    9649: ("a late limit, authenticator app", "auth.login,auth.totp", ", totp: true", LIMIT, True),
}

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
d = tempfile.mkdtemp()
procs = {}
for port, (_, checks, extra, _, _) in SITES.items():
    cfg = os.path.join(d, f"{port}.yaml")
    with open(cfg, "w") as f:
        f.write(f"""target: http://127.0.0.1:{port}/
auth:
  inbox:
    address: scan@lab.test
    pop3: {{host: 127.0.0.1, port: 9644, user: scan, password: Scan-mail-12345, tls: none}}
  register: {{count: 1{extra}}}
""")
    procs[port] = subprocess.Popen([yawast, "scan", "--config", cfg, "--level", "intrusive", "--checks", checks,
                                    "--format", "json", "--output", os.path.join(d, f"{port}.json")],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
ok = True
for port, (what, _, _, rules, reported) in SITES.items():
    procs[port].wait()
    rep = json.load(open(os.path.join(d, f"{port}.json")))
    got = {f["rule_id"] for f in rep["findings"]} & rules
    print(f"{port} {what}:")
    for r in sorted(rules):
        mark = "" if (r in got) == reported else "   <-- UNEXPECTED"
        ok = ok and not mark
        print(f"  {r}: {'reported' if r in got else '-'}{mark}")
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
