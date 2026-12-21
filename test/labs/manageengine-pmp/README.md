# ManageEngine Password Manager Pro lab

Password Manager Pro builds 12100 and 12101, built from ManageEngine's
public archive (archives.manageengine.com), for `apps.manageengine-xmlrpc`.

| Port | Password Manager Pro | Expected |
|---|---|---|
| 11002 (https) | build 12100 | `app.manageengine.cve-2022-35405` (certain) |
| 11003 (https) | build 12101 | nothing |

```sh
docker compose -f test/labs/manageengine-pmp/compose.yaml up -d --build   # several minutes
python3 test/labs/manageengine-pmp/validate.py
docker compose -f test/labs/manageengine-pmp/compose.yaml down
```

**The image.** The Dockerfile runs the 64-bit Linux installer with
`-i silent`, then:
1. Runs the server as an ordinary user, because the bundled PostgreSQL
   won't run as root, and gives its data directory `0700`.
2. Runs `pmp.sh start` at build time. Despite its name, that script only
   sets the environment up and unpacks the jars, then prints "Use wrapper
   to start PMP server."
3. Starts the server in the foreground with the Tanuki wrapper,
   `./wrapper ../conf/wrapper_lin.conf`.

**CVE-2022-35405.** `/xmlrpc` is an Apache XML-RPC server, open without
authentication on 12100. A call to a method that doesn't exist answers
"No such handler", in a response that declares XML-RPC's extensions
namespace. Extensions are what allow serialized Java objects.

The check sends a `<ex:serializable>` parameter holding a Java stream
header followed by junk. 12100 answers with the fault "Failed to read
result object: invalid type code: 61", which shows the bytes went to
`ObjectInputStream`; no object is built. 12101 answers with an empty 200.

PAM360 (before 5510) and Access Manager Plus (before 4303) have the same
endpoint, which is why the check isn't tied to Password Manager Pro.
