#!/usr/bin/env python3
"""Sends yawast's Spring4Shell probes to each lab server and prints the
responses and the verdict. Every value is invalid or unknown, so nothing is
set on the servers."""
import urllib.error, urllib.request, uuid

SERVERS = [("war-vuln", 8201, "vulnerable"), ("war-spring-fixed", 8202, "clean"),
           ("war-tomcat-fixed", 8203, "class loader only"), ("war-jdk8", 8204, "clean"),
           ("boot-jar", 8205, "class loader only")]
LOADER = "class.module.classLoader"
VALVE = LOADER + ".resources.context.parent.pipeline.first"

def get(port, extra):
    url = f"http://127.0.0.1:{port}/greeting?name=friend" + (f"&{extra}" if extra else "")
    try:
        r = urllib.request.urlopen(url, timeout=15)
        return r.status
    except urllib.error.HTTPError as e:
        return e.code

ok = True
for name, port, expect in SERVERS:
    rnd = lambda: "lab" + uuid.uuid4().hex[:8]
    probes = [("baseline", ""), ("class loader", LOADER + ".DefaultAssertionStatus=yawast"),
              ("unknown on loader", f"{LOADER}.{rnd()}=1"), ("valve", VALVE + ".rotatable=yawast"),
              ("unknown on valve", f"{VALVE}.{rnd()}=1")]
    try:
        st = {label: get(port, q) for label, q in probes}
    except OSError as e:
        print(f"{name}: unreachable ({e})"); ok = False; continue
    base = st["baseline"]
    loader = base < 400 and st["class loader"] == 400 and st["unknown on loader"] == base
    valve = loader and st["valve"] == 400 and st["unknown on valve"] == base
    verdict = "vulnerable" if valve else "class loader only" if loader else "clean"
    flag = "" if verdict == expect else "   <-- UNEXPECTED"
    ok = ok and verdict == expect
    print(f"{name}: {verdict}{flag}")
    print("    " + "  ".join(f"{k}={v}" for k, v in st.items()))
raise SystemExit(0 if ok else 1)
