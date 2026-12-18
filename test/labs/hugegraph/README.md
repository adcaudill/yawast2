# Apache HugeGraph lab

Apache HugeGraph Server, for `apps.hugegraph` (CVE-2024-27348, what
Metasploit's `apache_hugegraph_gremlin_rce` uses). `/gremlin` runs Groovy
in a sandbox (a SecurityManager) that trusts threads by name; a script that
renames its own thread with reflection gets past it, and can do anything.

| Port | HugeGraph | Expected |
|---|---|---|
| 9781 | 1.2.0, no authentication (the default) | `app.hugegraph.cve-2024-27348` (certain) |
| 9782 | 1.7.0, no authentication | `app.hugegraph.cve-2024-27348` (certain): the newest release's sandbox is bypassed too |
| 9783 | 1.3.0, authentication on (`PASSWORD`) | `apps.hugegraph`: nothing (every request needs credentials); `apps.hugegraph-jwt` reports `app.hugegraph.cve-2024-43441` (an admin JWT signed with the default secret) |
| 9784 | 1.7.0, authentication on (`PASSWORD`) | nothing from either: credentials needed, and its JWT secret isn't a default |

Apache's fix for the CVE is "1.3.0 with Java 11 and the auth system
enabled": the sandbox itself was never fixed (1.7.0 in its default mode is
as open as 1.2.0), so the check doesn't rule anything out by version.

```sh
docker compose -f test/labs/hugegraph/compose.yaml up -d
yawast scan http://127.0.0.1:9781/
python3 test/labs/hugegraph/validate.py   # all three at once
docker compose -f test/labs/hugegraph/compose.yaml down
```

The check reads one system property (`user.dir`) twice: as it is, which the
sandbox refuses (so it's in force), and after renaming the script's thread
to a random marker, which a bypassable sandbox allows. The thread gets its
name back in a `finally` block (the executor's threads are reused). Nothing
is written and no process starts, where the Metasploit module starts a
shell.

`validate.py` checks the findings, and that the vulnerable servers'
Gremlin threads are all still named `gremlin-server-exec-N` afterwards.
