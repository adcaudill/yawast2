"""A deliberately injectable application over real database servers, for
validating yawast's SQL injection check: each database has the same set of
query contexts (where the input lands in the SQL), response modes (what the
page shows when the query fails or succeeds), and request locations, plus
parameterized twins that must never be reported.

Every route builds its SQL by string concatenation on purpose. Run it only in
the lab's Docker network, bound to 127.0.0.1.
"""
import json
import os
import sqlite3
import threading
import time

import waitress
from flask import Flask, Response, abort, jsonify, redirect, render_template_string, request
from markupsafe import escape

app = Flask(__name__)

ROWS = [(1, "alpha"), (2, "beta"), (3, "gamma")]


# --- Databases ---------------------------------------------------------------

def mysql_connect(host):
    import pymysql
    return pymysql.connect(host=host, user="root", password="lab", database="lab", connect_timeout=5, autocommit=True)


def postgres_connect():
    import psycopg
    return psycopg.connect("host=postgres user=postgres password=lab dbname=lab connect_timeout=5", autocommit=True)


def mssql_connect():
    import pytds
    return pytds.connect(server="mssql", user="sa", password="Lab!Passw0rd", database="master", autocommit=True,
                         login_timeout=5)


_oracle_pool = None
_oracle_lock = threading.Lock()


class _Pooled:
    """A pooled Oracle connection whose close() returns it to the pool."""

    def __init__(self, pool):
        self.pool, self.conn = pool, pool.acquire()

    def __getattr__(self, name):
        return getattr(self.conn, name)

    def close(self):
        self.pool.release(self.conn)


def oracle_connect():
    # A pool, as applications use: Oracle's listener refuses connections
    # opened as fast as a scan sends requests (ORA-12516). The application's
    # own account, not SYSTEM.
    global _oracle_pool
    import oracledb
    with _oracle_lock:
        if _oracle_pool is None:
            _oracle_pool = oracledb.create_pool(user="lab", password="lab", dsn="oracle:1521/FREEPDB1", min=2, max=8,
                                                getmode=oracledb.POOL_GETMODE_WAIT)
    return _Pooled(_oracle_pool)


def sqlite_connect():
    c = sqlite3.connect("/tmp/lab.db", isolation_level=None)
    return c


DATABASES = {
    "mysql": {"name": "MySQL 8.4", "connect": lambda: mysql_connect("mysql"), "dialect": "mysql"},
    "mariadb": {"name": "MariaDB 11", "connect": lambda: mysql_connect("mariadb"), "dialect": "mysql"},
    "postgres": {"name": "PostgreSQL 17", "connect": postgres_connect, "dialect": "postgres"},
    "mssql": {"name": "Microsoft SQL Server 2022", "connect": mssql_connect, "dialect": "mssql"},
    "oracle": {"name": "Oracle Database 23ai Free", "connect": oracle_connect, "dialect": "oracle"},
    "sqlite": {"name": "SQLite 3", "connect": sqlite_connect, "dialect": "sqlite"},
}

# Placeholders for the safe twins, by driver.
PARAM = {"mysql": "%s", "postgres": "%s", "mssql": "%s", "oracle": ":1", "sqlite": "?"}

SCHEMA = {
    "mysql": ["CREATE TABLE IF NOT EXISTS items (id INT PRIMARY KEY, name VARCHAR(50))",
              "CREATE TABLE IF NOT EXISTS visits (ref VARCHAR(4000))",
              "CREATE TABLE IF NOT EXISTS so_values (k VARCHAR(20) PRIMARY KEY, v VARCHAR(400))",
              "CREATE TABLE IF NOT EXISTS so_comments (author VARCHAR(400), body VARCHAR(4000))",
              "CREATE TABLE IF NOT EXISTS so_suggestions (name VARCHAR(400))"],
    "postgres": ["CREATE TABLE IF NOT EXISTS items (id INT PRIMARY KEY, name VARCHAR(50))",
                 "CREATE TABLE IF NOT EXISTS visits (ref VARCHAR(4000))",
                 "CREATE TABLE IF NOT EXISTS so_values (k VARCHAR(20) PRIMARY KEY, v VARCHAR(400))",
                 "CREATE TABLE IF NOT EXISTS so_comments (author VARCHAR(400), body VARCHAR(4000))",
              "CREATE TABLE IF NOT EXISTS so_suggestions (name VARCHAR(400))"],
    "sqlite": ["CREATE TABLE IF NOT EXISTS items (id INT PRIMARY KEY, name VARCHAR(50))",
               "CREATE TABLE IF NOT EXISTS visits (ref VARCHAR(4000))",
               "CREATE TABLE IF NOT EXISTS so_values (k VARCHAR(20) PRIMARY KEY, v VARCHAR(400))",
               "CREATE TABLE IF NOT EXISTS so_comments (author VARCHAR(400), body VARCHAR(4000))",
              "CREATE TABLE IF NOT EXISTS so_suggestions (name VARCHAR(400))"],
    "mssql": ["IF OBJECT_ID('items') IS NULL CREATE TABLE items (id INT PRIMARY KEY, name VARCHAR(50))",
              "IF OBJECT_ID('visits') IS NULL CREATE TABLE visits (ref VARCHAR(4000))",
              "IF OBJECT_ID('so_values') IS NULL CREATE TABLE so_values (k VARCHAR(20) PRIMARY KEY, v VARCHAR(400))",
              "IF OBJECT_ID('so_comments') IS NULL CREATE TABLE so_comments (author VARCHAR(400), body VARCHAR(4000))",
              "IF OBJECT_ID('so_suggestions') IS NULL CREATE TABLE so_suggestions (name VARCHAR(400))"],
    "oracle": ["CREATE TABLE items (id NUMBER PRIMARY KEY, name VARCHAR2(50))",
               "CREATE TABLE visits (ref VARCHAR2(4000))",
               "CREATE TABLE so_values (k VARCHAR2(20) PRIMARY KEY, v VARCHAR2(400))",
               "CREATE TABLE so_comments (author VARCHAR2(400), body VARCHAR2(4000))",
               "CREATE TABLE so_suggestions (name VARCHAR2(400))"],
}

# The second-order scenarios' stored values, as each scan finds them.
SO_DEFAULTS = {"display": "Alice Smith", "signature": "Cheers", "bio": "Gardener", "nickname": "Al"}

_ready = {}
_ready_lock = threading.Lock()


def ready(db):
    """Creates and fills the tables once per database."""
    with _ready_lock:
        if _ready.get(db):
            return
        conn = DATABASES[db]["connect"]()
        cur = conn.cursor()
        dialect = DATABASES[db]["dialect"]
        for stmt in SCHEMA[dialect]:
            try:
                cur.execute(stmt)
            except Exception:  # noqa: BLE001 - Oracle has no IF NOT EXISTS: the table exists
                pass
        cur.execute("DELETE FROM items")
        for i, n in ROWS:
            cur.execute(f"INSERT INTO items (id, name) VALUES ({i}, '{n}')")
        so_reset(cur)
        if dialect == "oracle":
            conn.commit()
        conn.close()
        _ready[db] = True


def run(db, sql, params=None):
    """Runs sql and returns its rows (none for statements)."""
    ready(db)
    conn = DATABASES[db]["connect"]()
    cur = conn.cursor()
    try:
        if DATABASES[db]["dialect"] == "oracle" and params is None:
            # python-oracledb's thin driver parses statements itself and
            # rejects malformed SQL with its own DPY- errors; Java and OCI
            # applications see the server's ORA- errors. The server parses
            # the statement first (DBMS_SQL, closing its cursor whatever
            # happens: a ref cursor opened on bad SQL leaks, and a pooled
            # session reaches ORA-01000), then it runs as usual.
            cur.execute("""DECLARE c INTEGER := DBMS_SQL.OPEN_CURSOR;
BEGIN DBMS_SQL.PARSE(c, :q, DBMS_SQL.NATIVE); DBMS_SQL.CLOSE_CURSOR(c);
EXCEPTION WHEN OTHERS THEN DBMS_SQL.CLOSE_CURSOR(c); RAISE; END;""", q=sql)
        if params is None:
            if DATABASES[db]["dialect"] == "mssql":
                sql = sql.replace("%", "%%")  # python-tds formats the statement even without parameters
            cur.execute(sql)
        else:
            cur.execute(sql, tuple(params))
        rows = cur.fetchall() if cur.description else []
        if DATABASES[db]["dialect"] == "oracle":
            conn.commit()
        return [r[0] for r in rows]
    finally:
        try:
            cur.close()  # also when the statement failed: pooled sessions live on
        except Exception:  # noqa: BLE001 - already closed, or never opened
            pass
        conn.close()


# --- Query contexts -----------------------------------------------------------

def limit_sql(dialect, v):
    if dialect == "mssql":
        return f"SELECT TOP {v} name FROM items ORDER BY id"
    if dialect == "oracle":
        return f"SELECT name FROM items ORDER BY id FETCH FIRST {v} ROWS ONLY"
    return f"SELECT name FROM items ORDER BY id LIMIT {v}"


# Each context: a sample value, the injectable SQL, and its parameterized
# (or allow-listed) twin. Contexts a database has no form of are left out.
CONTEXTS = {
    "int": {"sample": "1", "sql": lambda d, v: f"SELECT name FROM items WHERE id = {v}",
            "safe": lambda d, v: (f"SELECT name FROM items WHERE id = {PARAM[d]}", [v])},
    "str": {"sample": "alpha", "sql": lambda d, v: f"SELECT name FROM items WHERE name = '{v}'",
            "safe": lambda d, v: (f"SELECT name FROM items WHERE name = {PARAM[d]}", [v])},
    "dquote": {"sample": "alpha", "only": ["mysql", "sqlite"],
               "sql": lambda d, v: f'SELECT name FROM items WHERE name = "{v}"',
               "safe": lambda d, v: (f"SELECT name FROM items WHERE name = {PARAM[d]}", [v])},
    "like": {"sample": "alp", "sql": lambda d, v: f"SELECT name FROM items WHERE name LIKE '%{v}%'",
             "safe": lambda d, v: (f"SELECT name FROM items WHERE name LIKE {PARAM[d]}", ["%" + v + "%"])},
    "paren": {"sample": "1", "sql": lambda d, v: f"SELECT name FROM items WHERE (id = {v})",
              "safe": lambda d, v: (f"SELECT name FROM items WHERE (id = {PARAM[d]})", [v])},
    "func": {"sample": "alpha", "sql": lambda d, v: f"SELECT name FROM items WHERE UPPER(name) = UPPER('{v}')",
             "safe": lambda d, v: (f"SELECT name FROM items WHERE UPPER(name) = UPPER({PARAM[d]})", [v])},
    "in": {"sample": "1", "sql": lambda d, v: f"SELECT name FROM items WHERE id IN ({v})",
           "safe": lambda d, v: (f"SELECT name FROM items WHERE id IN ({PARAM[d]})", [v])},
    "order": {"sample": "name", "sql": lambda d, v: f"SELECT name FROM items ORDER BY {v}",
              "safe": lambda d, v: (f"SELECT name FROM items ORDER BY {v if v in ('id', 'name') else 'id'}", None)},
    "limit": {"sample": "2", "sql": lambda d, v: limit_sql(d, v),
              "safe": lambda d, v: (limit_sql(d, int(v) if v.isdigit() else 1), None)},
    "insert": {"sample": "home", "sql": lambda d, v: f"INSERT INTO visits (ref) VALUES ('{v}')",
               "safe": lambda d, v: (f"INSERT INTO visits (ref) VALUES ({PARAM[d]})", [v])},
}

MODES = ["error", "json", "generic", "blind", "async", "safe"]


def contexts_for(db):
    dialect = DATABASES[db]["dialect"]
    return [c for c, spec in CONTEXTS.items() if dialect in spec.get("only", [dialect])]


# --- Pages -------------------------------------------------------------------

PAGE = """<!doctype html><html><head><title>{{ title }}</title></head><body>
<h1>{{ title }}</h1>
{% if error %}<p class="error">Database error: {{ error }}</p>{% endif %}
{% if rows is not none %}<ul>{% for r in rows %}<li>{{ r }}</li>{% endfor %}</ul><p>{{ rows|length }} items</p>{% endif %}
{% if message %}<p>{{ message }}</p>{% endif %}
</body></html>"""


def respond(db, ctx, mode, value):
    dialect = DATABASES[db]["dialect"]
    spec = CONTEXTS[ctx]
    title = f"{DATABASES[db]['name']}: {ctx} ({mode})"
    if mode == "async":
        # A worker runs the query later: nothing shown, nothing to time
        # (only an out-of-band lookup tells). At /<db>/async/<ctx>, so a
        # scan of /<db>/ (whose time-based rows a busy database would
        # disturb) doesn't send them its probes.
        def later(sql=spec["sql"](dialect, value)):
            time.sleep(0.5)
            try:
                run(db, sql)
            except Exception:  # noqa: BLE001 - nobody sees it
                pass
        threading.Thread(target=later, daemon=True).start()
        return render_template_string(PAGE, title=title, error=None, rows=None, message="Queued. Thank you."), 200
    try:
        if mode == "safe":
            sql, params = spec["safe"](dialect, value)
            rows = run(db, sql, params)
        else:
            rows = run(db, spec["sql"](dialect, value))
    except Exception as e:  # noqa: BLE001 - the error is what the page shows
        if mode == "error":
            return render_template_string(PAGE, title=title, error=str(e), rows=None, message=None), 500
        if mode == "json":
            return jsonify({"error": str(e)}), 500
        if mode in ("generic", "safe"):
            return render_template_string(PAGE, title=title, error=None, rows=None, message="An error occurred."), 500
        return render_template_string(PAGE, title=title, error=None, rows=None, message="Thank you."), 200
    if mode == "blind":
        return render_template_string(PAGE, title=title, error=None, rows=None, message="Thank you."), 200
    if ctx == "insert":
        return (jsonify({"status": "recorded"}) if mode == "json" else
                render_template_string(PAGE, title=title, error=None, rows=None, message="Recorded."))
    if mode == "json":
        return jsonify({"items": rows})
    return render_template_string(PAGE, title=title, error=None, rows=rows, message=None)


@app.route("/<db>/")
def index(db):
    if db not in DATABASES:
        abort(404)
    links = []
    for ctx in contexts_for(db):
        for mode in MODES:
            if mode == "async":
                continue  # /<db>/async/
            sample = CONTEXTS[ctx]["sample"]
            links.append(f'<li><a href="/{db}/{ctx}/{mode}?q={sample}">{ctx} / {mode}</a></li>')
    resp = Response(f"""<!doctype html><html><head><title>{DATABASES[db]['name']}</title></head><body>
<h1>{DATABASES[db]['name']}</h1><ul>{''.join(links)}</ul>
<form method="post" action="/{db}/form"><input name="name" value="alpha"><button>Search</button></form>
<form method="post" action="/{db}/form-safe"><input name="name" value="alpha"><button>Search</button></form>
<p><a href="/{db}/openapi.json">API</a> <a href="/{db}/cookie">Preferences</a> <a href="/{db}/header">Region</a></p>
<h2>Second order</h2><ul>
<li><a href="/{db}/so/profile">Profile</a> <a href="/{db}/so/inbox">Inbox</a></li>
<li><a href="/{db}/so/footer">Email footer</a> <a href="/{db}/so/digest">Digest</a></li>
<li><a href="/{db}/so/about">About me</a></li>
<li><a href="/{db}/so/comments">Comments</a> <a href="/{db}/so/stats">Stats</a></li>
<li><a href="/{db}/so/suggestions">Suggestions</a></li>
<li><a href="/{db}/so/safe-profile">Profile (safe)</a> <a href="/{db}/so/safe-inbox">Inbox (safe)</a></li></ul>
</body></html>""", mimetype="text/html")
    resp.set_cookie("sort", "alpha", path=f"/{db}/")
    return resp


@app.route("/<db>/async/")
def async_index(db):
    """The async mode's endpoints, scanned on their own (probe.py --oob)."""
    if db not in DATABASES:
        abort(404)
    links = "".join(f'<li><a href="/{db}/async/{ctx}?q={CONTEXTS[ctx]["sample"]}">{ctx} / async</a></li>'
                    for ctx in contexts_for(db))
    return f"<!doctype html><html><head><title>{DATABASES[db]['name']}: async</title></head><body><ul>{links}</ul></body></html>"


@app.route("/<db>/async/<ctx>")
def async_endpoint(db, ctx):
    """The async mode, under /<db>/async/ (a scan of it stays there)."""
    if db not in DATABASES or ctx not in contexts_for(db):
        abort(404)
    return respond(db, ctx, "async", request.args.get("q", ""))


@app.route("/<db>/<ctx>/<mode>")
def endpoint(db, ctx, mode):
    if db not in DATABASES or ctx not in contexts_for(db) or mode not in MODES:
        abort(404)
    return respond(db, ctx, mode, request.args.get("q", ""))


# Request locations: the str context, error mode, from a form, a JSON body,
# a cookie, and a header.
@app.route("/<db>/form", methods=["POST"])
def form(db):
    if db not in DATABASES:
        abort(404)
    return respond(db, "str", "error", request.form.get("name", ""))


@app.route("/<db>/form-safe", methods=["POST"])
def form_safe(db):
    if db not in DATABASES:
        abort(404)
    return respond(db, "str", "safe", request.form.get("name", ""))


@app.route("/<db>/api/search", methods=["POST"])
def api(db):
    if db not in DATABASES:
        abort(404)
    body = request.get_json(silent=True) or {}
    return respond(db, "str", "json", str(body.get("name", "")))


@app.route("/<db>/cookie")
def cookie(db):
    if db not in DATABASES:
        abort(404)
    return respond(db, "str", "error", request.cookies.get("sort", "alpha"))


@app.route("/<db>/header")
def header(db):
    if db not in DATABASES:
        abort(404)
    # Responses that depend on a header say so (Vary), as caches need.
    resp = app.make_response(respond(db, "str", "error", request.headers.get("X-Region", "alpha")))
    resp.headers["Vary"] = "X-Region"
    return resp


@app.route("/<db>/openapi.json")
def openapi(db):
    if db not in DATABASES:
        abort(404)
    doc = {
        "openapi": "3.0.3",
        "info": {"title": f"{db} lab API", "version": "1"},
        "servers": [{"url": f"/{db}"}],
        "paths": {"/api/search": {"post": {
            "operationId": "search", "summary": "Search items",
            "requestBody": {"required": True, "content": {"application/json": {"schema": {
                "type": "object", "properties": {"name": {"type": "string", "example": "alpha"}}}}}},
            "responses": {"200": {"description": "Items"}}}},
            "/so/api/bio": {"put": {
                "operationId": "setBio", "summary": "Update your bio",
                "requestBody": {"required": True, "content": {"application/json": {"schema": {
                    "type": "object", "properties": {"bio": {"type": "string", "example": "Gardener"}}}}}},
                "responses": {"200": {"description": "Saved"}}}}},
    }
    return Response(json.dumps(doc), mimetype="application/json")


# --- Second order ----------------------------------------------------------
#
# Values stored safely (parameters), then read back and put in SQL by
# concatenation on another page: the classic second-order flaw. The pages
# that store show nothing wrong.

def so_reset(cur):
    cur.execute("DELETE FROM so_values")
    cur.execute("DELETE FROM so_comments")
    cur.execute("DELETE FROM so_suggestions")
    for k, v in SO_DEFAULTS.items():
        cur.execute(f"INSERT INTO so_values (k, v) VALUES ('{k}', '{v}')")


def so_get(db, k):
    rows = run(db, f"SELECT v FROM so_values WHERE k = {PARAM[DATABASES[db]['dialect']]}", [k])
    return rows[0] if rows else ""


def so_set(db, k, v):
    run(db, f"UPDATE so_values SET v = {PARAM[DATABASES[db]['dialect']]} WHERE k = '{k}'", [v])


def so_page(db, title, body, status=200):
    return Response(f"""<!doctype html><html><head><title>{title}</title></head><body>
<p><a href="/{db}/">{DATABASES[db]['name']}</a></p><h1>{title}</h1>{body}</body></html>""", status=status, mimetype="text/html")


def so_edit(db, key, field, path, label):
    """An edit form for one stored value (it shows the value as it is)."""
    if request.method == "POST":
        so_set(db, key, request.form.get(field, ""))
        return redirect(f"/{db}/so/{path}", code=303)
    v = so_get(db, key)
    return so_page(db, label, f"""<form method="post" action="/{db}/so/{path}">
<label>{label} <input name="{field}" value="{escape(v)}"></label><button>Save</button></form>""")


@app.route("/<db>/so/profile", methods=["GET", "POST"])
def so_profile(db):
    if db not in DATABASES:
        abort(404)
    return so_edit(db, "display", "display_name", "profile", "Display name")


@app.route("/<db>/so/footer", methods=["GET", "POST"])
def so_footer(db):
    """The email footer (a page named for settings is held by yawast's safety filter as configuration)."""
    if db not in DATABASES:
        abort(404)
    return so_edit(db, "signature", "signature", "footer", "Email footer")


@app.route("/<db>/so/safe-profile", methods=["GET", "POST"])
def so_safe_profile(db):
    if db not in DATABASES:
        abort(404)
    return so_edit(db, "nickname", "nickname", "safe-profile", "Nickname")


@app.route("/<db>/so/inbox")
def so_inbox(db):
    """The display name in SQL; the error shown."""
    if db not in DATABASES:
        abort(404)
    name = so_get(db, "display")
    try:
        rows = run(db, f"SELECT name FROM items WHERE name = '{name}'")
    except Exception as e:  # noqa: BLE001
        return so_page(db, "Inbox", f"<p class='error'>Database error: {escape(str(e))}</p>", 500)
    return so_page(db, "Inbox", f"<p>Messages for {escape(name)}: {len(rows)}</p>")


@app.route("/<db>/so/digest")
def so_digest(db):
    """The signature in SQL; an error quietly shows nothing."""
    if db not in DATABASES:
        abort(404)
    sig = so_get(db, "signature")
    try:
        rows = run(db, f"SELECT name FROM items WHERE name <> '{sig}' ORDER BY id")
    except Exception:  # noqa: BLE001
        rows = []
    if not rows:
        return so_page(db, "Digest", "<p>No entries.</p>")
    return so_page(db, "Digest", "<ul>" + "".join(f"<li>{escape(r)}</li>" for r in rows) + "</ul>")


@app.route("/<db>/so/api/bio", methods=["GET", "PUT"])
def so_api_bio(db):
    if db not in DATABASES:
        abort(404)
    if request.method == "PUT":
        body = request.get_json(silent=True) or {}
        so_set(db, "bio", str(body.get("bio", "")))
        return jsonify({"status": "saved"})
    return jsonify({"bio": so_get(db, "bio")})


@app.route("/<db>/so/about")
def so_about(db):
    """The bio in SQL, as JSON; the error in it."""
    if db not in DATABASES:
        abort(404)
    bio = so_get(db, "bio")
    try:
        rows = run(db, f"SELECT name FROM items WHERE name = '{bio}'")
    except Exception as e:  # noqa: BLE001
        return jsonify({"error": str(e)}), 500
    return jsonify({"bio": bio, "matches": len(rows)})


@app.route("/<db>/so/comments", methods=["GET", "POST"])
def so_comments(db):
    """Each post creates a comment (stored with parameters)."""
    if db not in DATABASES:
        abort(404)
    p = PARAM[DATABASES[db]["dialect"]]
    if request.method == "POST":
        run(db, f"INSERT INTO so_comments (author, body) VALUES ({p}, {p})",
            [request.form.get("author", ""), request.form.get("body", "")])
        return redirect(f"/{db}/so/comments", code=303)
    n = run(db, "SELECT COUNT(*) FROM so_comments")
    return so_page(db, "Comments", f"""<p>{n[0] if n else 0} comments</p><form method="post" action="/{db}/so/comments">
<input name="author" placeholder="Your name"><textarea name="body"></textarea><button>Post</button></form>""")


@app.route("/<db>/so/stats")
def so_stats(db):
    """Each author in SQL; a bare 500 if any failed (the others still run)."""
    if db not in DATABASES:
        abort(404)
    authors = run(db, "SELECT author FROM so_comments")
    total, failed = 0, False
    for a in authors:
        try:
            total += len(run(db, f"SELECT name FROM items WHERE name = '{a}'"))
        except Exception:  # noqa: BLE001
            failed = True
    if failed:
        return so_page(db, "Stats", "<p>An error occurred.</p>", 500)
    return so_page(db, "Stats", f"<p>{len(authors)} authors, {total} matches</p>")


@app.route("/<db>/so/suggestions", methods=["GET", "POST"])
def so_suggestions_form(db):
    """A suggestion is stored (with parameters); no page ever uses it, but
    the nightly job does (suggestions_job). (A newsletter signup, which
    sends mail, is held by yawast's safety filter.)"""
    if db not in DATABASES:
        abort(404)
    if request.method == "POST":
        run(db, f"INSERT INTO so_suggestions (name) VALUES ({PARAM[DATABASES[db]['dialect']]})",
            [request.form.get("name", "")])
        suggestions_job(db)
        return so_page(db, "Suggestions", "<p>Thanks for the suggestion.</p>")
    return so_page(db, "Suggestions", f"""<form method="post" action="/{db}/so/suggestions">
<input name="name" placeholder="A product we should stock"><button>Add</button></form>""")


_jobs = set()
_jobs_lock = threading.Lock()


def suggestions_job(db):
    """The "nightly" job (every few seconds here): it puts each suggestion
    in SQL by concatenation, and nobody sees what happens (only an
    out-of-band lookup from a stored value can tell)."""
    with _jobs_lock:
        if db in _jobs:
            return
        _jobs.add(db)

    def loop():
        while True:
            time.sleep(3)
            try:
                for name in run(db, "SELECT name FROM so_suggestions"):
                    try:
                        run(db, f"SELECT name FROM items WHERE name = '{name}'")
                    except Exception:  # noqa: BLE001 - nobody sees it
                        pass
            except Exception:  # noqa: BLE001
                pass
    threading.Thread(target=loop, daemon=True).start()


@app.route("/<db>/so/safe-inbox")
def so_safe_inbox(db):
    if db not in DATABASES:
        abort(404)
    name = so_get(db, "nickname")
    rows = run(db, f"SELECT name FROM items WHERE name = {PARAM[DATABASES[db]['dialect']]}", [name])
    return so_page(db, "Inbox", f"<p>Messages for {escape(name)}: {len(rows)}</p>")


@app.route("/<db>/so/reset", methods=["POST"])
def so_reset_route(db):
    """For probe.py: every scan finds the stored values as they began."""
    if db not in DATABASES:
        abort(404)
    ready(db)
    conn = DATABASES[db]["connect"]()
    cur = conn.cursor()
    so_reset(cur)
    if DATABASES[db]["dialect"] == "oracle":
        conn.commit()
    conn.close()
    return "reset"


@app.route("/")
def home():
    return "".join(f'<p><a href="/{db}/">{d["name"]}</a></p>' for db, d in DATABASES.items())


@app.route("/<db>/ready")
def is_ready(db):
    """For probe.py: 200 once the database answers."""
    if db not in DATABASES:
        abort(404)
    try:
        run(db, "SELECT name FROM items WHERE id = 1")
        return "ready"
    except Exception as e:  # noqa: BLE001
        return str(e), 503


if __name__ == "__main__":
    # Not Flask's own server, which closes the connection after each answer:
    # Docker runs out of them after some 10,000 in a minute, and drops
    # requests of every scan under way.
    waitress.serve(app, host="0.0.0.0", port=8000, threads=64)
