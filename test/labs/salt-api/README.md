# Salt API lab

Salt's REST API (rest_cherrypy, HTTPS, vulhub's configuration) for
`apps.salt-api`: before 3002.1 (3001.3, 3000.5, 2019.2.7) `/run`'s SSH
client takes any token (CVE-2020-25592), and puts its `ssh_priv` option in a
shell command as given (CVE-2020-16846).

| Port | Salt | Expected |
|---|---|---|
| 10391 | 3002 (vulhub's image) | `app.salt.cve-2020-25592` (firm) |
| 10392 | 3002.1 (vulhub's recipe at 3002.1, `fixed/`; Jinja2 and MarkupSafe of the time, the certificate made with openssl) | nothing (401) |
| 10390 | interactsh-server (`*.oast.lab`) | |

```sh
docker compose -f test/labs/salt-api/compose.yaml up -d --build
python3 test/labs/salt-api/validate.py
docker compose -f test/labs/salt-api/compose.yaml down
```

The check posts `/run` with the SSH client, a random hex token, and a
target and roster that match nothing (the client returns before
connecting or generating its key), then the same with a malformed token:
3002 answers the first past authentication (a 500 from the client) and
refuses the second (401); 3002.1 refuses both. Nothing runs.

**Not found by the generic `inject.cmdi`:** the SSH client creates the key's
directory (`os.makedirs` of `ssh_priv`'s directory) before it runs the
command, so a value without a `/` fails first, and one with a `/` makes the
server create directories named by the value. A generic probe can't reach
it without writing to the server; this check proves the authentication
bypass that opens it instead.
