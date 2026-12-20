# CouchDB lab

Apache CouchDB, for `apps.couchdb`. `setup.sh` makes the system databases
(vulhub's `init.sh`).

| Port | CouchDB | Expected (at `--level intrusive`) |
|---|---|---|
| 10858 | 2.1.0 (vulhub's image) | `app.couchdb.cve-2017-12635` |
| 10859 | 2.1.1 (official image) | nothing |

```sh
docker compose -f test/labs/couchdb/compose.yaml up -d
python3 test/labs/couchdb/validate.py
docker compose -f test/labs/couchdb/compose.yaml down
```

The check signs up `yw<random>` with two `roles` keys: the first holding
`yawast-<random>`, a role only an administrator may set (and no
privilege), the second empty. 2.1.0 validates with the last and stores the
first, so the user's `/_session` shows the role; 2.1.1 shows none.
Setting the role plainly is refused ("Only _admin may set roles"). The
user then deletes its own document. `_admin` works the same way, which is
why the check never sends it.
