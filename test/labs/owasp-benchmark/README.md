# OWASP Benchmark

[OWASP Benchmark for Java](https://owasp.org/www-project-benchmark/) 1.2, built from a
pinned commit: 2,740 test cases, each a real flaw or a look-alike that is safe. It
measures what yawast misses and what it reports wrongly, for the injection checks.

```sh
docker compose up -d --build    # a few minutes; answers at https://127.0.0.1:10951/benchmark/
python3 score.py ./yawast
docker compose down
```

The crawl finds the cases itself: no API description is given. Measured on a build of
December 2026, on an arm64 Mac:

| Category | Found | Reported wrongly |
|---|---|---|
| Command injection | 126 of 126 | 0 of 125 |
| LDAP injection | 27 of 27 | 0 of 32 |
| Path traversal | 109 of 133 | 0 of 135 |
| SQL injection | 272 of 272 | 0 of 232 |
| XPath injection | 15 of 15 | 0 of 20 |
| Cross-site scripting | 246 of 246 | 0 of 209 |
| **All** | **795 of 819 (97%)** | **0 of 753** |

Before the changes this lab led to, it was 370 of 819 (45%), and 0 of 753.

The path traversal cases missed can't be shown from outside. Ten look for `Test.txt`
in the directory named, and no such file exists on the server. Fourteen take the path
from a header's *name*, which can't hold a slash.

Read the score with care: the checks were improved against these cases, which are
short, alike, and answer at once. It shows what the checks can do when they reach an
input, and little about reaching one in a real application.

Not scored: crypto, hash, weakrand, and trustbound, which leave nothing in a
response; and securecookie, whose 67 cases all set one cookie, reported once.

The server runs as root and 70 of its cases empty the file they're given, to write it.
A scanner that names `/etc/passwd` empties it, and then finds nothing in the cases
that read it. After a scan, `docker compose exec app wc -c /etc/passwd` should not
say 0.
