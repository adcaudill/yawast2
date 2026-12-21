# Atlassian Bitbucket lab

Bitbucket Data Center 8.0.2, 8.0.3 and 9.4.28 from Atlassian's images,
for `apps.bitbucket`.

| Port | Bitbucket | Expected |
|---|---|---|
| 10986 | 8.0.2 | `app.bitbucket.cve-2022-36804` (firm), `app.bitbucket.cve-2026-21589` (certain) |
| 10987 | 8.0.3 | `app.bitbucket.cve-2026-21589` |
| 10993 | 9.4.28 | nothing |

```sh
python3 test/labs/bitbucket/validate.py   # starts, sets up and scans, about 10 minutes
docker compose -f test/labs/bitbucket/compose.yaml down -v
```

**Setup.** `setup.py` walks the setup wizard. Each step posts back to
`/setup` with a `step` field, and every field must be sent, even unused
ones, or the server answers 500. The choices:
- the built-in database;
- Atlassian's published "10 user Bitbucket Data Center license, expires
  in 3 hours";
- `admin` / `lab-only-password`.

It then uses the REST API as the admin to make a project (`LAB`), a
repository (`pub`), mark the repository public, and commit a README.
Anyone can then list the repository at `/rest/api/latest/repos`.

**CVE-2022-36804.** The check lists public repositories anonymously,
then asks the first one's archive:
`/rest/api/latest/projects/LAB/repos/pub/archive?filename=x&at=x&path=x&prefix=x%00--exec=sleep%20n%20%23%00--remote=origin`.

The NUL bytes start new arguments to `git archive`. 8.0.2's error shows
it: `git archive --format=zip --prefix=x --exec=sleep 4 --remote=origin/ -- x x`.
git runs `--exec`'s command with the remote's path after it, which
`sleep` rejects ("invalid time interval 'origin/'"). The trailing `#`
turns that path into a shell comment.

Timed with controls, 8.0.2 answers after the delays asked for (3 s, 6 s,
3 s, against about 70 ms for the controls). 8.0.3 answers at once.

A server with no public repository isn't checked, because anonymous
users can't reach the archive API there. 9.4.28 is one such server:
Bitbucket 9 turns public access off by default, so anonymous users can't
list its repositories (401).

**CVE-2026-21589.** The check identifies Bitbucket by
`/rest/api/latest/application-properties` (`"displayName":"Bitbucket"`).
watchTowr's path,
`/s/1.0/_/download/resources/com.atlassian.bitbucket.server.bitbucket-webpack-INTERNAL:avatar/avatar/`,
needs exactly five `..::` segments before `WEB-INF::urlrewrite.xml`; four
or six answer 500. That path serves the file on 8.0.2 and 8.0.3.
`web.xml` is refused on Bitbucket, which is why watchTowr read
`urlrewrite.xml`. Fixed in 9.4.26; 9.4.28 answers 404.
