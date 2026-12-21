# Spring Cloud Config lab

A Spring Cloud Config Server with the native backend (`config/`, mounted
at `/config`), built from `app/` at three releases, for
`apps.spring-cloud-config`.

| Port | Config Server | Expected |
|---|---|---|
| 10745 | 2.2.1 | `app.spring-cloud-config.cve-2020-5410` |
| 10746 | 2.2.2 | `app.spring-cloud-config.cve-2020-5410` |
| 10747 | 2.2.3 | nothing (400) |

```sh
docker compose -f test/labs/spring-cloud-config/compose.yaml up -d --build   # Maven builds take a few minutes
python3 test/labs/spring-cloud-config/validate.py
docker compose -f test/labs/spring-cloud-config/compose.yaml down
```

CVE-2020-5410: the application's name is decoded twice, so
`..%252F..%252F...etc%252Fpasswd%23yawast` names `/etc/passwd` (the
fragment drops the `-default.properties` the server adds). The server
reads it as a properties file and answers JSON: the root line becomes the
property `"root": "x:0:0:root:/root:/bin/bash"`, which the check matches.
The generic traversal check looks for the file as it is, and nothing
links to a Config Server (its root is a 404), so this is a dedicated check
that first asks `/application/default` for the server's property sources.

Not shown: CVE-2020-5405 (a label of `..(_)`, before 2.2.2). 2.2.1 answers
the forms tried (`/foo/default/..(_)..(_).../etc/passwd`, encoded or not)
with a 500 (a NullPointerException in `ResourceController`) rather than
the file.
