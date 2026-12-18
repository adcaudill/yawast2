#!/usr/bin/env python3
"""Validates the generic checks against other labs' real releases, built for
dedicated probes: it scans each target below whose lab is up (start the
labs first; those not up are skipped and listed) with the generic check and
the request given, and checks the finding's rule, parameter and
confidence, or that nothing is reported. Pass yawast's path as the first
argument, or have it on PATH."""
import json, os, shutil, ssl, subprocess, sys, tempfile, urllib.error, urllib.request

OOB_WEBLOGIC = ["--oob", "http://127.0.0.1:9420", "--oob-domain", "oast.lab", "--oob-token", "lab-only-oob-token", "--oob-wait", "15s"]
OOB_OFBIZ = ["--oob", "http://127.0.0.1:9790", "--oob-domain", "oast.lab", "--oob-token", "lab-only-oob-token", "--oob-wait", "15s"]
WSAT = ('<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Header>'
        '<work:WorkContext xmlns:work="http://bea.com/2004/06/soap/workarea/"><java version="1.4.0" class="java.beans.XMLDecoder">'
        '<string>lab</string></java></work:WorkContext></soapenv:Header><soapenv:Body/></soapenv:Envelope>')
XMLRPC = ('<?xml version="1.0"?><methodCall><methodName>ping</methodName><params><param><value><string>lab</string></value>'
          '</param></params></methodCall>')
GEOJSON = "api/geojson?url=https://example.com/a.json"
KUBIO = "?__kubio-site-edit-iframe-preview=1&__kubio-site-edit-iframe-classic-template=index.php"

# lab, name, URL, the checks, extra scan arguments, and the finding expected
# (rule, parameter, confidence) or None.
TARGETS = [
    ("metabase-geojson", "Metabase 0.40.4 (CVE-2021-41277)", "http://127.0.0.1:9271/" + GEOJSON, "inject.path-traversal", [],
     ("inject.path-traversal", "url", "certain")),
    ("metabase-geojson", "Metabase 0.40.5", "http://127.0.0.1:9272/" + GEOJSON, "inject.path-traversal", [], None),
    ("spark", "Spark 3.2.1, ACLs on (CVE-2022-33891)", "http://127.0.0.1:9801/?doAs=spark", "inject.cmdi", ["--level", "intrusive"],
     ("inject.cmdi", "doAs", "firm")),
    ("spark", "Spark 3.2.1, ACLs off", "http://127.0.0.1:9802/?doAs=spark", "inject.cmdi", ["--level", "intrusive"], None),
    ("spark", "Spark 3.2.2, ACLs on", "http://127.0.0.1:9803/?doAs=spark", "inject.cmdi", ["--level", "intrusive"], None),
    ("wordpress-kubio", "Kubio 2.5.1 (CVE-2025-2294)", "http://127.0.0.1:10201/" + KUBIO, "inject.path-traversal", [],
     ("inject.path-traversal", "__kubio-site-edit-iframe-classic-template", "certain")),
    ("wordpress-kubio", "Kubio 2.5.2", "http://127.0.0.1:10202/" + KUBIO, "inject.path-traversal", [], None),
    ("weblogic", "WebLogic 10.3.6 (CVE-2017-10271)", "http://127.0.0.1:9421/wls-wsat/CoordinatorPortType",
     "discovery.target,inject.deserialization",
     ["--method", "POST", "--content-type", "text/xml", "--data", WSAT, "--level", "intrusive"] + OOB_WEBLOGIC,
     ("inject.deserialization", None, "firm")),
    ("weblogic", "WebLogic 12.2.1.3", "http://127.0.0.1:9422/wls-wsat/CoordinatorPortType", "discovery.target,inject.deserialization",
     ["--method", "POST", "--content-type", "text/xml", "--data", WSAT, "--level", "intrusive"] + OOB_WEBLOGIC, None),
    ("ofbiz", "OFBiz 17.12.01 (CVE-2020-9496)", "https://127.0.0.1:9791/webtools/control/xmlrpc", "discovery.target,inject.deserialization",
     ["--method", "POST", "--content-type", "text/xml", "--data", XMLRPC, "--level", "intrusive"] + OOB_OFBIZ,
     ("inject.deserialization", "serializable", "firm")),
    ("ofbiz", "OFBiz 18.12.14", "https://127.0.0.1:9794/webtools/control/xmlrpc", "discovery.target,inject.deserialization",
     ["--method", "POST", "--content-type", "text/xml", "--data", XMLRPC, "--level", "intrusive"] + OOB_OFBIZ, None),
]

yawast = sys.argv[1] if len(sys.argv) > 1 else shutil.which("yawast")
if not yawast:
    raise SystemExit("yawast not found (pass its path)")
insecure = ssl._create_unverified_context()
insecure.set_ciphers("DEFAULT:@SECLEVEL=0")  # old labs' TLS (Webmin 1.910)


def up(url):
    try:
        urllib.request.urlopen(url, timeout=10, context=insecure)
    except urllib.error.HTTPError:
        return True
    except OSError:
        return False
    return True


d = tempfile.mkdtemp()
procs, skipped = [], set()
for lab, name, url, checks, extra, want in TARGETS:
    if not up(url):
        skipped.add(lab)
        continue
    out = os.path.join(d, "".join(c if c.isalnum() else "_" for c in name) + ".json")
    args = [yawast, "scan", url] + extra + ["--checks", "recon.root," + checks, "--format", "json", "--output", out]
    procs.append((name, want, subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL), out))
ok = bool(procs)
for name, want, p, out in procs:
    p.wait()
    rule = want[0] if want else None
    fs = [f for f in json.load(open(out))["findings"]
          if f["rule_id"].startswith(("inject.", "http.static")) and f["rule_id"] != "inject.deserialization.input"]
    got = sorted({(f["rule_id"], f["location"].get("parameter"), f["confidence"]) for f in fs})
    good = got == ([want] if want else [])
    ok = ok and good
    print(f"{name}: {got or 'nothing'}" + ("" if good else f"   <-- want {want or 'nothing'}"))
if skipped:
    print("not up (skipped):", ", ".join(sorted(skipped)))
shutil.rmtree(d)
raise SystemExit(0 if ok else 1)
