#!/usr/bin/env python3
"""Prints a Kimai instance's state (row counts of every table, and the users,
teams, customers, and invoices), to compare before and after a scan.

    python3 snapshot.py kimai250 > before.txt"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
db = sys.argv[1] if len(sys.argv) > 1 else "kimai250"


def sql(q):
    out = subprocess.run(["docker", "compose", "-f", os.path.join(HERE, "compose.yaml"), "exec", "-T", "mysql", "mysql",
                          "-uroot", "-plab", "-N", db, "-e", q], check=True, capture_output=True, text=True).stdout
    return [line.split("\t") for line in out.splitlines() if line]


print("## rows")
for (t,) in sql("SHOW TABLES"):
    if t in ("migration_versions", "kimai2_sessions") or not t.startswith("kimai2_"):
        continue
    print(t, sql(f"SELECT COUNT(*) FROM `{t}`")[0][0])
print("## users")
for r in sql("SELECT username, email, enabled, roles FROM kimai2_users ORDER BY username"):
    print(*r)
print("## teams")
for r in sql("SELECT t.name, u.username, ut.teamlead FROM kimai2_teams t JOIN kimai2_users_teams ut ON ut.team_id = t.id "
             "JOIN kimai2_users u ON u.id = ut.user_id ORDER BY t.name, u.username"):
    print(*r)
print("## customers")
for r in sql("SELECT name, visible, company, email, homepage FROM kimai2_customers ORDER BY name"):
    print(*r)
print("## invoices")
for r in sql("SELECT invoice_number, status, total, payment_date FROM kimai2_invoices ORDER BY invoice_number"):
    print(*r)
