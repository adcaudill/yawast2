# Spring functional web static files lab

A WebFlux.fn app (Netty) serving `/files/**` from a directory on disk with
`RouterFunctions.resources("/files/**", new FileSystemResource("/app/files/"))`,
as Spring's documentation shows, for the generic `http.static-traversal`
(`app/`, built on the Spring Boot version given).

| Port | Spring Framework (Boot) | Expected |
|---|---|---|
| 10601 | 6.1.12 (3.3.3; CVE-2024-38816) | `http.static-traversal` (certain), `dot-encoded-slashes-first` |
| 10602 | 6.1.13 (3.3.4; CVE-2024-38819) | nothing (below) |
| 10603 | 6.1.14 (3.3.5) | nothing |

```sh
docker compose -f test/labs/spring-routerfn/compose.yaml up -d --build
python3 test/labs/spring-routerfn/validate.py
docker compose -f test/labs/spring-routerfn/compose.yaml down
```

Before 6.1.13 the path was decoded, then checked with `StringUtils.cleanPath`,
which counts an empty segment as a directory a `..` climbs out of, and the
file opened as written, where the system collapses empty segments: so
`/files/.%2F%2F%2F%2F..%2F..%2F..%2Fetc%2Fpasswd` looks to Spring like
`etc/passwd` inside the directory and opens `/etc/passwd`. The `.` keeps the
slashes from being stripped as leading ones (the check's
`encoded-slashes-first` form, from Nexus, has none, and Spring strips its
slashes); the slash after it is a separator, so there's one more slash
than climbs. Plain and encoded dots without the empty segments are refused
by every version.

**CVE-2024-38819 (6.1.13) isn't found:** its way out is a symbolic link to a
directory inside the served one (the reporter's proof of concept links `/`
in as `link`, then `link/%2e%2e/etc/passwd`). A scan can't know a link's
name, so no check, generic or dedicated, reaches it; the lab has no link.
