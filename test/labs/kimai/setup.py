#!/usr/bin/env python3
"""Sets up both Kimai instances for GHSA-v33r-r6h2-8wr7 as its proof of
concept has it: alice leads TeamA, whose customer SecretCorp has an invoice;
bob leads TeamB, whose customer BobCorp has one. Both are team leads (who may
view invoices), peers: a scan as alice with bob as --login-user2.

Users are made with Kimai's console, their first-sign-in wizard marked done;
teams, customers, and invoices with SQL (the API reads invoices but doesn't
make them)."""
import os
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
COMPOSE = ["docker", "compose", "-f", os.path.join(HERE, "compose.yaml")]
INSTANCES = {"kimai-vulnerable": "kimai250", "kimai-fixed": "kimai251"}


def console(service, *args):
    subprocess.run(COMPOSE + ["exec", "-T", service, "/opt/kimai/bin/console", *args], check=False,
                   capture_output=True)


def sql(db, statements):
    subprocess.run(COMPOSE + ["exec", "-T", "mysql", "mysql", "-uroot", "-plab", db], input=statements.encode(),
                   check=True, capture_output=True)


for service, db in INSTANCES.items():
    console(service, "kimai:user:create", "alice", "alice@example.com", "ROLE_TEAMLEAD", "Alice-pass-12345")
    console(service, "kimai:user:create", "bob", "bob@example.com", "ROLE_TEAMLEAD", "Bob-pass-12345")
    sql(db, """
DELETE FROM kimai2_invoices; DELETE FROM kimai2_customers_teams; DELETE FROM kimai2_users_teams;
DELETE FROM kimai2_customers WHERE name IN ('SecretCorp', 'BobCorp'); DELETE FROM kimai2_teams WHERE name IN ('TeamA', 'TeamB');
DELETE FROM kimai2_user_preferences WHERE name IN ('__wizards__', '__pw_reset__');
INSERT INTO kimai2_user_preferences (user_id, name, value)
  SELECT id, '__wizards__', 'intro,profile' FROM kimai2_users WHERE username IN ('alice', 'bob');
INSERT INTO kimai2_teams (name, color) VALUES ('TeamA', '#3366cc'), ('TeamB', '#cc6633');
INSERT INTO kimai2_users_teams (user_id, team_id, teamlead)
  SELECT u.id, t.id, 1 FROM kimai2_users u JOIN kimai2_teams t ON (u.username, t.name) IN (('alice', 'TeamA'), ('bob', 'TeamB'));
INSERT INTO kimai2_customers (name, visible, country, currency, timezone, company, created_at)
  VALUES ('SecretCorp', 1, 'US', 'USD', 'UTC', 'SecretCorp Inc.', NOW()), ('BobCorp', 1, 'US', 'USD', 'UTC', 'BobCorp LLC', NOW());
INSERT INTO kimai2_customers_teams (customer_id, team_id)
  SELECT c.id, t.id FROM kimai2_customers c JOIN kimai2_teams t ON (c.name, t.name) IN (('SecretCorp', 'TeamA'), ('BobCorp', 'TeamB'));
INSERT INTO kimai2_invoices (customer_id, user_id, invoice_number, created_at, timezone, total, tax, currency, status, due_days, vat, invoice_filename)
  SELECT c.id, u.id, CONCAT('INV-', c.name), NOW(), 'UTC', IF(c.name = 'SecretCorp', 15000, 900), 0, 'USD', 'new', 30, 0, CONCAT(c.name, '.pdf')
  FROM kimai2_customers c JOIN kimai2_users u ON (c.name, u.username) IN (('SecretCorp', 'alice'), ('BobCorp', 'bob'));
""")
    print(service, "set up")
