#!/usr/bin/env python3
"""Walks a fresh PaperCut MF's configuration wizard to its end (the lab
password for the admin account, every other field as offered), so the
server is set up. Pass the server's base URLs."""
import html, http.cookiejar, os, re, sys, urllib.error, urllib.parse, urllib.request


def fields(form):
    data, radios = [], set()
    for tag in re.findall(r"<select[^>]*>.*?</select>|<(?:input|textarea)[^>]*>", form, re.S):
        name = re.search(r'name="([^"]+)"', tag)
        if not name:
            continue
        name = html.unescape(name.group(1))
        kind = (re.search(r'type="([^"]+)"', tag) or [None, "text"])[1].lower()
        value = html.unescape((re.search(r'value="([^"]*)"', tag) or [None, ""])[1])
        if tag.startswith("<select"):
            opts = re.findall(r'<option[^>]*value="([^"]*)"[^>]*>', tag)
            sel = re.search(r'<option[^>]*selected[^>]*value="([^"]*)"|<option[^>]*value="([^"]*)"[^>]*selected', tag)
            value = (sel.group(1) or sel.group(2)) if sel else (opts[0] if opts else "")
        elif kind == "password":
            value = "lab-only-password"
        elif kind == "radio":
            if name in radios:
                continue  # the group's first option, unless another is checked
            checked = [t for t in re.findall(r"<input[^>]*>", form)
                       if 'type="radio"' in t and f'name="{name}"' in t and "checked" in t]
            if checked:
                value = html.unescape((re.search(r'value="([^"]*)"', checked[0]) or [None, ""])[1])
            radios.add(name)
        elif kind == "checkbox":
            if "checked" not in tag:
                continue
            value = value or "on"
        elif kind == "submit":
            if value.lower() not in ("next", "finish", "next »", "continue"):
                continue
        elif kind == "text" and not value:
            value = "lab"
        data.append((name, value))
    return data


def walk(base):
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    page = op.open(base + "/app", timeout=60).read().decode(errors="ignore")
    for _ in range(15):
        title = (re.findall(r"<title>([^<]*)", page) or ["?"])[0]
        if "Configuration Wizard" not in title or "Setup Completed" in title or "Complete" in title:
            print(f"{base}: {title.strip()}")
            return
        form = re.search(r"<form[^>]*action=\"([^\"]+)\"[^>]*>(.*?)</form>", page, re.S)
        if not form:
            print(f"{base}: no form on {title}")
            return
        if os.environ.get("DEBUG"):
            print(title.strip(), fields(form.group(2)))
        action = urllib.parse.urljoin(base + "/", html.unescape(form.group(1)))
        req = urllib.request.Request(action, data=urllib.parse.urlencode(fields(form.group(2))).encode(),
                                     headers={"Origin": base, "Referer": base + "/app"})  # its CSRF check
        try:
            page = op.open(req, timeout=120).read().decode(errors="ignore")
        except urllib.error.HTTPError as e:
            body = re.sub(r"<[^>]+>", " ", e.read().decode(errors="ignore"))
            print(f"{base}: {title.strip()}: {e.code} {' '.join(body.split())[:300]}")
            return
    print(f"{base}: stopped at {title}")


for b in sys.argv[1:]:
    walk(b.rstrip("/"))
