#!/usr/bin/env python3
"""Registers the scan's account (yawastscan), once WebGoat is up."""
import http.cookiejar, sys, time, urllib.parse, urllib.request

BASE = "http://127.0.0.1:8691/WebGoat"
USER, PASSWORD = "yawastscan", "Scan-pass1"

for attempt in range(90):
    try:
        urllib.request.urlopen(BASE + "/login", timeout=5)
        break
    except Exception:
        time.sleep(2)
else:
    sys.exit("WebGoat isn't up")
jar = http.cookiejar.CookieJar()
o = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
o.open(BASE + "/registration", timeout=30)
r = o.open(BASE + "/register.mvc", urllib.parse.urlencode(
    {"username": USER, "password": PASSWORD, "matchingPassword": PASSWORD, "agree": "agree"}).encode(), timeout=60)
print("registered", USER, "->", r.geturl())
