# GoAhead CGI lab

GoAhead with vulhub's CGI program (`app/index`, a Perl script: GoAhead's
CGI must be a dynamically linked program, as Perl is), for the generic
`http.cgi-env` (CVE-2017-17562).

| Port | GoAhead | Expected (scanning `/cgi-bin/index`) |
|---|---|---|
| 10890 | 3.6.4 (vulhub's image) | `http.cgi-env` |
| 10891 | 3.6.5 (built from vulhub's mirror of the source, `app/`) | nothing |

```sh
docker compose -f test/labs/goahead-cgi/compose.yaml up -d --build
python3 test/labs/goahead-cgi/validate.py
docker compose -f test/labs/goahead-cgi/compose.yaml down
```

Before 3.6.5, GoAhead sets one environment variable per request
parameter for a CGI program, `LD_PRELOAD` among them: a shared library
posted as the body (`LD_PRELOAD=/proc/self/fd/0`) runs in the program.
The check asks CGI programs (pages under `/cgi-bin/`, or named `.cgi`,
`.pl`, `.sh`) with `?LD_DEBUG=help` instead: glibc's loader prints its
list of options and exits, so the answer is the list in place of the page.
GoAhead takes its first line for a header (lowercased); the check matches
the list below it. 3.6.5 prefixes the variables it takes from the
request, and the page comes back as usual.

The CGI program isn't linked from GoAhead's welcome page, so the lab
scans it directly; on a real device the crawl, or a scan of the program's
URL, finds it.
