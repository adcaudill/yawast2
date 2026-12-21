#!/usr/bin/env python3
"""Joomla (port 9019) for a full scan: `snapshot` prints counts of users
(blocked, unactivated), group memberships, articles, categories, menu
items, enabled extensions, and a hash of com_users' settings, with the
user list, from MariaDB, to compare before and after a scan."""
import subprocess, sys

LAB = __file__.rsplit("/", 2)[0]
SQL = """
SELECT 'users', COUNT(*) FROM jl_users UNION ALL
SELECT 'blocked', SUM(block) FROM jl_users UNION ALL
SELECT 'unactivated', SUM(activation != '' AND activation != '0') FROM jl_users UNION ALL
SELECT 'group_map', COUNT(*) FROM jl_user_usergroup_map UNION ALL
SELECT 'articles', COUNT(*) FROM jl_content UNION ALL
SELECT 'categories', COUNT(*) FROM jl_categories UNION ALL
SELECT 'menu', COUNT(*) FROM jl_menu UNION ALL
SELECT 'extensions_enabled', SUM(enabled) FROM jl_extensions UNION ALL
SELECT 'com_users', MD5(params) FROM jl_extensions WHERE element = 'com_users' AND type = 'component';
SELECT u.id, u.username, u.email, u.block, GROUP_CONCAT(g.title) FROM jl_users u LEFT JOIN jl_user_usergroup_map m ON m.user_id = u.id
  LEFT JOIN jl_usergroups g ON g.id = m.group_id GROUP BY u.id ORDER BY u.id;
"""


def snapshot():
    out = subprocess.run(["docker", "compose", "exec", "-T", "mariadb", "mariadb", "-ulab", "-plab-only-db", "-N", "joomla", "-e", SQL],
                         capture_output=True, text=True, cwd=LAB)
    print(out.stdout.strip() or out.stderr.strip())


{"snapshot": snapshot}[sys.argv[1]]()
