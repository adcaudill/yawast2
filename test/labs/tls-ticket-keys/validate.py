#!/usr/bin/env python3
"""Checks tls.ticket-key against real nginx servers: the key name it reads
must be the fixed server's key file's first 16 bytes; then, with a
baseline report backdated three days (standing in for an earlier scan) and
both servers restarted, the fixed server, whose key survives restarts, is
reported as not rotated, and the default one, whose key is new each start,
isn't. A baseline from an hour ago reports nothing. Pass yawast's path as
the first argument, or have it on PATH. Run from this directory."""
import datetime, json, os, shutil, subprocess, sys, tempfile, time

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
PORTS = {"fixed": 9571, "default": 9572}


def scan(port, baseline=None):
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "report.json")
        args = [yawast, "tls", f"127.0.0.1:{port}", "--checks", "tls.config,tls.ticket-key", "--format", "json", "--output", out]
        if baseline:
            args += ["--baseline", baseline]
        subprocess.run(args, check=False, capture_output=True)
        return json.load(open(out))


def key(rep):
    return next((o["value"] for o in rep["observations"] if o["kind"] == "tls.ticket-key"), None)


def flagged(rep):
    return any(f["rule_id"] == "tls.ticket.key-not-rotated" for f in rep["findings"])


def backdated(rep, path, hours):
    rep = dict(rep)
    at = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=hours)
    rep["finished_at"] = at.strftime("%Y-%m-%dT%H:%M:%SZ")
    json.dump(rep, open(path, "w"))


problems = []
file_name = subprocess.run(["docker", "compose", "exec", "-T", "fixed", "sh", "-c", "head -c 16 /etc/nginx/ticket.key | od -An -tx1"],
                           check=True, capture_output=True, text=True).stdout.replace(" ", "").replace("\n", "")
first = {name: scan(port) for name, port in PORTS.items()}
if key(first["fixed"]) != file_name:
    problems.append(f"fixed: key name {key(first['fixed'])}, the key file says {file_name}")
subprocess.run(["docker", "compose", "restart"], check=True, capture_output=True)
time.sleep(3)
with tempfile.TemporaryDirectory() as d:
    for name, port in PORTS.items():
        old, recent = os.path.join(d, name + "-old.json"), os.path.join(d, name + "-recent.json")
        backdated(first[name], old, 72)
        backdated(first[name], recent, 1)
        again, soon = scan(port, old), scan(port, recent)
        want = name == "fixed"
        if flagged(again) != want:
            problems.append(f"{name}: not-rotated finding {flagged(again)}, want {want} (keys {key(first[name])} then {key(again)})")
        if flagged(soon):
            problems.append(f"{name}: reported against a baseline an hour old")
        print(f"{name:8} key {key(first[name])} -> {key(again)}; reported {flagged(again)}")
print("ok" if not problems else "\n".join(problems))
raise SystemExit(0 if not problems else 1)
