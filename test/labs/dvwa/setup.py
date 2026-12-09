#!/usr/bin/env python3
"""Creates each DVWA's database (its setup page), once it's up."""
import http.cookiejar, re, sys, time, urllib.parse, urllib.request

PORTS = {"low": 8671, "medium": 8672, "high": 8673, "impossible": 8674}


def setup(port):
    jar = http.cookiejar.CookieJar()
    o = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    tok = lambda b: (re.search(r"name=['\"]user_token['\"] value=['\"]([^'\"]+)", b) or [None, ""])[1]
    base = f"http://127.0.0.1:{port}"
    body = o.open(base + "/login.php", timeout=30).read().decode()
    o.open(base + "/login.php", urllib.parse.urlencode({"user_token": tok(body), "username": "admin", "password": "password", "Login": "Login"}).encode(), timeout=30)
    body = o.open(base + "/setup.php", timeout=30).read().decode()
    body = o.open(base + "/setup.php", urllib.parse.urlencode({"user_token": tok(body), "create_db": "Create / Reset Database"}).encode(), timeout=60).read().decode()
    return "Database has been created" in body


for level, port in PORTS.items():
    for attempt in range(10):
        try:
            if setup(port):
                print(level, "ok")
                break
        except Exception as e:  # not up yet
            pass
        time.sleep(5)
    else:
        print(level, "failed")
        sys.exit(1)
