# Ollama lab

Ollama's API from the official images (no authentication, as it ships),
for `apps.ollama` (CVE-2024-39719).

| Port | Ollama | Expected |
|---|---|---|
| 10754 | 0.5.4 | `app.ollama.cve-2024-39719` |
| 10755 | 0.5.5 | nothing |

```sh
docker compose -f test/labs/ollama/compose.yaml up -d
python3 test/labs/ollama/validate.py
docker compose -f test/labs/ollama/compose.yaml down
```

`/api/create` read a modelfile from the `path` given. For `/etc/passwd`
the error is that its first line isn't a modelfile command; for a file
that doesn't exist it is "no such file or directory". Neither creates a
model. The lab tried releases from 0.1.33 to 0.5.7: every one before
0.5.5 leaks (the advisory's "through 0.3.14" understates it); 0.5.5
dropped `path` ("neither 'from' or 'files' was specified" for both).

Not shown: CVE-2024-39722 (`/api/push`, before 0.1.46) and CVE-2024-37032
(digests, before 0.1.34). Every name tried for `/api/push` was parsed as
a model name before reaching a path, and the digest traversal needs a
registry of the attacker's to pull from.
