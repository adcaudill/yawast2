#!/usr/bin/env python3
"""Paperless-ngx (port 9027) for a full scan: `seed` uploads two small
documents and makes a tag and a correspondent, as the site administrator;
`snapshot` prints counts of users, groups, documents, tags, correspondents,
document types, saved views, mail accounts and rules, workflows, share
links, and the users, to compare before and after a scan."""
import base64, json, sys, time, urllib.request, uuid

BASE = "http://127.0.0.1:9027"
AUTH = "Basic " + base64.b64encode(b"siteadmin:Siteadmin-pass-12345").decode()


def api(method, path, body=None, raw=None, ctype="application/json"):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(BASE + path, data=data, method=method,
                                 headers={"Authorization": AUTH, "Content-Type": ctype, "Accept": "application/json; version=7"})
    with urllib.request.urlopen(req, timeout=120) as r:
        text = r.read().decode()
        return json.loads(text) if text.strip().startswith(("{", "[")) else text


def seed():
    api("POST", "/api/tags/", {"name": "lab", "color": "#a6cee3"})
    api("POST", "/api/correspondents/", {"name": "Lab Supplier"})
    for name, text in [("invoice.txt", "Invoice 1001 from Lab Supplier, total 42.00"), ("notes.txt", "Meeting notes for the lab.")]:
        b = uuid.uuid4().hex
        body = (f"--{b}\r\nContent-Disposition: form-data; name=\"document\"; filename=\"{name}\"\r\nContent-Type: text/plain\r\n\r\n"
                f"{text}\r\n--{b}\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\n{name[:-4].title()}\r\n--{b}--\r\n").encode()
        print(name, api("POST", "/api/documents/post_document/", raw=body, ctype=f"multipart/form-data; boundary={b}"))
    for _ in range(60):  # consumed in the background
        if api("GET", "/api/documents/")["count"] >= 2:
            break
        time.sleep(3)
    print("documents", api("GET", "/api/documents/")["count"])


def snapshot():
    for p in ["users", "groups", "documents", "tags", "correspondents", "document_types", "storage_paths", "saved_views",
              "mail_accounts", "mail_rules", "workflows", "share_links", "custom_fields", "notes"]:
        try:
            r = api("GET", f"/api/{p}/?page_size=1")
            print(p, r.get("count") if isinstance(r, dict) else "?")
        except Exception as e:  # noqa: BLE001
            print(p, "-", str(e)[:60])
    for u in api("GET", "/api/users/?page_size=100")["results"]:
        print(u["id"], u["username"], u["email"], "active" if u["is_active"] else "inactive", "superuser" if u["is_superuser"] else "")


{"seed": seed, "snapshot": snapshot}[sys.argv[1]]()
