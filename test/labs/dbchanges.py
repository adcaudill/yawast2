#!/usr/bin/env python3
"""Shows what a scan changed in a lab's database: each table's rows added,
changed, and removed.

    python3 dbchanges.py save CONTAINER FILE      # before the scan
    python3 dbchanges.py diff CONTAINER FILE [--ignore REGEXP] [--rows N]

CONTAINER runs MySQL, MariaDB (its root password in the environment), or
PostgreSQL. A scan at the intrusive level adds records. It should change or
remove none that it didn't add, but for what the application itself keeps
(sessions, counters, caches, the time of the last sign-in): --ignore leaves
tables or table.column out.
"""
import argparse
import collections
import json
import re
import subprocess

SYSTEM = {"information_schema", "mysql", "performance_schema", "sys"}
VALUE = re.compile(rb"'((?:[^'\\]|\\.|'')*)'|([^,()']+)", re.S)


def run(container, script):
    p = subprocess.run(["docker", "exec", container, "sh", "-c", script], capture_output=True, check=False)
    if p.returncode:
        raise SystemExit(p.stderr.decode(errors="replace")[-600:])
    return p.stdout


def mysql(container):
    pw = 'P="${MARIADB_ROOT_PASSWORD:-$MYSQL_ROOT_PASSWORD}"; export MYSQL_PWD="$P"; '
    client = pw + "C=$(command -v mariadb || command -v mysql); $C -uroot -N -e 'show databases'"
    out = {}
    databases = [db for db in run(container, client).decode().split() if db not in SYSTEM]
    for db in databases:
        keys = run(container, pw + "C=$(command -v mariadb || command -v mysql); $C -uroot -N -e \"select table_name, column_name "
                   f"from information_schema.key_column_usage where table_schema='{db}' and constraint_name='PRIMARY' order by ordinal_position\"")
        primary = collections.defaultdict(list)
        for line in keys.decode().splitlines():
            table, column = line.split("\t")
            primary[table].append(column)
        dump = run(container, pw + "D=$(command -v mariadb-dump || command -v mysqldump); $D -uroot --no-create-info --skip-extended-insert "
                   f"--complete-insert --skip-triggers --single-transaction --hex-blob --no-tablespaces {db}")
        for line in dump.split(b"\n"):
            m = re.match(rb"INSERT INTO `([^`]+)` \((.*?)\) VALUES \((.*)\);$", line, re.S)
            if not m:
                continue
            table = m[1].decode()
            name = table if len(databases) == 1 else f"{db}.{table}"
            columns = re.findall(r"`([^`]+)`", m[2].decode())
            values = [(a if q else b).decode(errors="replace") for a, b, q in
                      ((v[1] or b"", v[2] or b"", v[0].startswith(b"'")) for v in VALUE.finditer(m[3]))]
            add(out, name, dict(zip(columns, values)), primary[table])
    return out


def postgres(container):
    psql = 'psql -U "${POSTGRES_USER:-postgres}" -d "${POSTGRES_DB:-${POSTGRES_USER:-postgres}}" -At '
    out = {}
    keys = run(container, psql + "-c \"select tc.table_name, kc.column_name from information_schema.table_constraints tc join "
               "information_schema.key_column_usage kc using (constraint_name, table_schema) where tc.constraint_type='PRIMARY KEY' "
               "order by kc.ordinal_position\"")
    primary = collections.defaultdict(list)
    for line in keys.decode().splitlines():
        table, column = line.split("|")
        primary[table].append(column)
    tables = run(container, psql + "-c \"select tablename from pg_tables where schemaname='public'\"").decode().split()
    for table in tables:
        for line in run(container, psql + f"-c 'select row_to_json(t) from \"{table}\" t'").decode(errors="replace").splitlines():
            add(out, table, {k: json.dumps(v) if not isinstance(v, str) else v for k, v in json.loads(line).items()}, primary[table])
    return out


def add(out, table, row, primary):
    key = "|".join(row.get(c, "") for c in primary) if primary else json.dumps(row, sort_keys=True)
    out.setdefault(table, {})[key] = row


def rows(container):
    kind = run(container, "command -v psql >/dev/null && echo pg || echo my").decode().strip()
    return postgres(container) if kind == "pg" else mysql(container)


def difference(a, b):
    """The part of two values that differs, with a little before it."""
    a, b = a or "", b or ""
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    i = max(0, i - 20) if max(len(a), len(b)) > 60 else 0
    return f"{'...' * bool(i)}{a[i:i + 80]!r} -> {b[i:i + 80]!r}"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["save", "diff"])
    ap.add_argument("container")
    ap.add_argument("file")
    ap.add_argument("--ignore", default="$^", help="tables, or table.column, not to compare")
    ap.add_argument("--rows", type=int, default=6, help="changed and removed rows shown of a table")
    args = ap.parse_args()
    now = rows(args.container)
    if args.command == "save":
        with open(args.file, "w", encoding="utf-8") as f:
            json.dump(now, f)
        print(len(now), "tables,", sum(map(len, now.values())), "rows")
        return
    with open(args.file, encoding="utf-8") as f:
        before = json.load(f)
    ignore = re.compile(args.ignore)
    added = {}
    for table in sorted(set(before) | set(now)):
        if ignore.fullmatch(table):
            continue
        was, is_ = before.get(table, {}), now.get(table, {})
        if n := len(is_.keys() - was.keys()):
            added[table] = n
        gone = sorted(was.keys() - is_.keys())
        changed = []
        for k in was.keys() & is_.keys():
            cols = {c: (was[k].get(c), is_[k].get(c)) for c in was[k] if was[k].get(c) != is_[k].get(c) and not ignore.fullmatch(f"{table}.{c}")}
            if cols:
                changed.append((k, cols))
        if gone or changed:
            print(f"{table}: {len(gone)} removed, {len(changed)} changed of {len(was)}")
        for k in gone[:args.rows]:
            print("  -", k[:60], json.dumps(was[k])[:200])
        for k, cols in sorted(changed)[:args.rows]:
            print("  ~", k[:60], "; ".join(f"{c}: {difference(a, b)}" for c, (a, b) in cols.items())[:600])
    print("added:", ", ".join(f"{t} {n}" for t, n in sorted(added.items(), key=lambda x: -x[1])) or "none")


if __name__ == "__main__":
    main()
