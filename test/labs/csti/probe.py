#!/usr/bin/env python3
"""Sends each lab page a marker and {{a*b}}, loads it in headless Chrome, and
prints whether the framework evaluated the expression. Set CHROME to the
browser's path if it isn't found."""
import os, random, shutil, subprocess, urllib.parse

PAGES = {"angular18": True, "angular15": True, "angular-nonbind": False, "angular-outside": False,
         "vue2": True, "vue3": True, "vue3-vpre": False, "none": False}
CANDIDATES = [os.environ.get("CHROME", ""), "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
              shutil.which("google-chrome") or "", shutil.which("chromium") or "", shutil.which("chromium-browser") or ""]
chrome = next((c for c in CANDIDATES if c and os.path.exists(c)), None)
if not chrome:
    raise SystemExit("no Chrome or Chromium found (set CHROME)")

ok = True
for page, vulnerable in PAGES.items():
    a, b = random.randint(101, 999), random.randint(11, 99)
    marker = "lab%06d" % random.randint(0, 999999)
    url = f"http://127.0.0.1:8501/{page}.php?name=" + urllib.parse.quote(f"{marker}{{{{{a}*{b}}}}}")
    dom = subprocess.run([chrome, "--headless=new", "--disable-gpu", "--dump-dom", url],
                         capture_output=True, text=True, timeout=60).stdout
    evaluated = f"{marker}{a*b}" in dom and f"{marker}{{{{" not in dom
    flag = "" if evaluated == vulnerable else "   <-- UNEXPECTED"
    ok = ok and evaluated == vulnerable
    print(f"{page:16} {'evaluated' if evaluated else 'not evaluated'}{flag}")
raise SystemExit(0 if ok else 1)
