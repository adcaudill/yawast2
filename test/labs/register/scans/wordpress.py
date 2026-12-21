#!/usr/bin/env python3
"""WordPress (port 9018) for a full scan: `seed` publishes two posts (one
with a comment) and a page, and saves a private post, through wp-cli;
`snapshot` prints counts of users (by role), posts by status and type,
comments, active plugins, and a hash of the options that matter, with the
user list, to compare before and after a scan."""
import hashlib, json, subprocess, sys

LAB = __file__.rsplit("/", 2)[0]


def wp(*args):
    out = subprocess.run(["docker", "compose", "exec", "-T", "wpcli", "wp", *args], capture_output=True, text=True, cwd=LAB)
    return out.stdout.strip()


def seed():
    p1 = wp("post", "create", "--post_title=Welcome to the lab", "--post_content=Lab content.", "--post_status=publish", "--porcelain")
    wp("post", "create", "--post_title=Release notes", "--post_content=Notes.", "--post_status=publish")
    wp("post", "create", "--post_type=page", "--post_title=About", "--post_content=About the lab.", "--post_status=publish")
    wp("post", "create", "--post_title=Private plans", "--post_content=Secret.", "--post_status=private")
    wp("comment", "create", f"--comment_post_ID={p1}", "--comment_content=First!", "--comment_author=siteadmin")
    print("seeded, first post", p1)


def snapshot():
    users = json.loads(wp("user", "list", "--fields=ID,user_login,user_email,roles", "--format=json") or "[]")
    print("users", len(users))
    for t in ("post", "page"):
        for s in ("publish", "private", "draft", "trash"):
            print(f"{t} {s}", wp("post", "list", f"--post_type={t}", f"--post_status={s}", "--format=count"))
    print("comments", wp("comment", "list", "--format=count"))
    print("plugins", wp("plugin", "list", "--status=active", "--field=name"))
    opts = {o: wp("option", "get", o) for o in ("users_can_register", "default_role", "siteurl", "home", "admin_email", "blogname")}
    print("options", hashlib.md5(json.dumps(opts, sort_keys=True).encode()).hexdigest(), opts["default_role"], opts["users_can_register"])
    for u in users:
        print(u["ID"], u["user_login"], u["user_email"], u["roles"])


{"seed": seed, "snapshot": snapshot}[sys.argv[1]]()
