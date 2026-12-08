"""Flask and ldap3: a staff list by department (errors become a generic
500), and a JSON API looking up a user by uid (errors are returned). /safe/
escapes values with escape_filter_chars."""
from flask import Flask, abort, jsonify, request
from ldap3 import Connection, Server
from ldap3.utils.conv import escape_filter_chars

app = Flask(__name__)
SERVER = Server("openldap", 389)


def conn():
    return Connection(SERVER, "cn=admin,dc=example,dc=org", "admin-lab-password", auto_bind=True)


def v(s, safe):
    return escape_filter_chars(s) if safe else s


@app.get("/")
def index():
    return ('<html><body><h1>Staff</h1><ul><li><a href="/staff?dept=Sales">Sales staff</a></li>'
            '<li><a href="/safe/staff?dept=Sales">Sales staff (safe)</a></li></ul>'
            '<p>API: POST /api/user {"uid": "..."} (and /safe/api/user)</p></body></html>')


def staff(safe):
    dept = request.args.get("dept", "")
    c = conn()
    try:
        c.search("ou=people,dc=example,dc=org", f"(&(objectClass=inetOrgPerson)(ou={v(dept, safe)}))", attributes=["cn", "title"])
    except Exception:  # noqa: BLE001 - a generic error page
        abort(500)
    rows = "".join(f"<li>{e.cn.value}, {e.title.value}</li>" for e in c.entries)
    return f"<html><body><h1>Staff: {dept}</h1>{'<ul>' + rows + '</ul>' if rows else '<p>No staff.</p>'}</body></html>"


def user(safe):
    uid = (request.get_json(silent=True) or {}).get("uid", "")
    c = conn()
    try:
        c.search("ou=people,dc=example,dc=org", f"(uid={v(uid, safe)})", attributes=["cn", "mail"])
    except Exception as e:  # noqa: BLE001 - the API returns its errors
        return jsonify(error=f"{type(e).__name__}: {e}"), 400
    if not c.entries:
        return jsonify(found=False), 404
    e = c.entries[0]
    return jsonify(found=True, name=e.cn.value, mail=e.mail.value)


app.add_url_rule("/staff", "staff", lambda: staff(False))
app.add_url_rule("/safe/staff", "safe_staff", lambda: staff(True))
app.add_url_rule("/api/user", "user", lambda: user(False), methods=["POST"])
app.add_url_rule("/safe/api/user", "safe_user", lambda: user(True), methods=["POST"])
