#!/usr/bin/env python3
"""Checks http.clock against the lab, three times each: the server ten
minutes behind (Python's HTTP server under libfaketime) is reported, and
the one on the real clock isn't. Pass yawast's path as the first argument,
or have it on PATH."""
import json, os, shutil, subprocess, sys, tempfile

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
ok = True
for port, want in ((9591, True), (9592, False)):
    got = []
    for _ in range(3):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "r.json")
            subprocess.run([yawast, "scan", f"http://127.0.0.1:{port}/", "--checks", "http.clock", "--format", "json",
                            "--output", out], check=False, capture_output=True)
            got.append(any(f["rule_id"] == "http.clock-skew" for f in json.load(open(out))["findings"]))
    good = got == [want] * 3
    ok = ok and good
    print(f"{port} {'behind' if want else 'synced'}: {got}{'' if good else '   <-- UNEXPECTED'}")
raise SystemExit(0 if ok else 1)
