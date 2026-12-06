#!/usr/bin/env python3
"""Sends yawast's four React2Shell probes to each lab server and prints the
responses and the verdict. Nothing is executed on the servers."""
import http.client, re, uuid

SERVERS = [("next-16-0-6", 8301, True), ("next-16-0-7", 8302, False), ("next-15-5-6", 8303, True),
           ("next-15-5-7", 8304, False), ("next-16-5-0", 8305, False), ("pages-16-0-6", 8306, False)]

def send(port, root):
    b = "----lab" + uuid.uuid4().hex[:16]
    body = (f"--{b}\r\nContent-Disposition: form-data; name=\"1\"\r\n\r\n{{}}\r\n"
            f"--{b}\r\nContent-Disposition: form-data; name=\"0\"\r\n\r\n{root}\r\n--{b}--\r\n")
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    c.request("POST", "/", body=body.encode(), headers={"Next-Action": uuid.uuid4().hex,
              "Content-Type": f"multipart/form-data; boundary={b}"})
    r = c.getresponse()
    return r.status, r.getheader("Content-Type", ""), r.read()

def flight_error(status, ctype, body):
    return status == 500 and ctype.startswith("text/x-component") and re.search(rb'(?m)^[0-9a-f]+:E\{"digest"', body)

def missing(n):
    return '["$1:' + ":".join("lab" + uuid.uuid4().hex[:6] for _ in range(n)) + '"]'

ok = True
for name, port, vulnerable in SERVERS:
    probes = [("trigger", missing(2)), ("control", missing(1)),
              ("constructor", '["$1:constructor:constructor:name:length"]'), ("trigger again", missing(2))]
    try:
        res = [(label, send(port, root)) for label, root in probes]
    except OSError as e:
        print(f"{name}: unreachable ({e})"); ok = False; continue
    t, c, p, t2 = (r for _, r in res)
    verdict = bool(flight_error(*t) and not flight_error(*c) and c[0] != 500 and not flight_error(*p)
                   and p[0] == c[0] and flight_error(*t2))
    flag = "" if verdict == vulnerable else "   <-- UNEXPECTED"
    ok = ok and verdict == vulnerable
    print(f"{name}: {'VULNERABLE' if verdict else 'not vulnerable'}{flag}")
    for label, (st, ct, body) in res:
        print(f"    {label:14} {st} {ct.split(';')[0]:18} {body[:70]!r}")
raise SystemExit(0 if ok else 1)
