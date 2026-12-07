# Tomcat lab

Real Apache Tomcat servers, for validating yawast's Tomcat checks
(`discovery.tomcat-version`, `apps.tomcat.manager-password`,
`apps.tomcat.put`, `apps.tomcat.partial-put`, the Tomcat entries of `discovery.files`,
`http.directory-listing`, Tomcat in `software.versions` and the stack
profile) and catching generic checks' false positives on Tomcat. Spring4Shell
(`apps.spring4shell`), which needs Tomcat too, has its own lab
([spring4shell](../spring4shell/)).

| Service | Port | Tomcat | Setup |
|---|---|---|---|
| current | 8981 | 11.0 | the welcome page and documentation, as shipped |
| put-vuln | 8982 | 8.5.20 | `readonly=false` on the DefaultServlet: JSP upload (CVE-2017-12617); the image's own docs, examples, and Manager (refused from outside: 403) |
| put-fixed | 8983 | 8.5.23 (fixed) | the same |
| managers | 8984 | 9.0 | Manager and Host Manager reachable from anywhere, signing in as `tomcat`/`s3cret` (the documented example), directory listings on (`/files/`), the Struts 2 showcase |
| managers-strong | 8985 | 9.0 | the consoles reachable, with strong passwords, for an account named `admin` (a name the scan guesses) among them |
| hardened | 8986 | 11.0 | `ErrorReportValve` with `showReport` and `showServerInfo` off, no bundled applications |
| session-put-9 | 8931 | 9.0.98 | CVE-2025-24813: `readonly=false`, partial PUT (the default), `PersistentManager` with a `FileStore` in `conf/context.xml`, and a page that uses the session |
| session-put-9-fixed | 8932 | 9.0.99 (fixed) | the same |
| session-put-10 | 8933 | 10.1.34 | the same |
| session-put-10-fixed | 8934 | 10.1.35 (fixed) | the same |
| session-put-11 | 8935 | 11.0.2 | the same |
| session-put-11-fixed | 8936 | 11.0.3 (fixed) | the same |
| session-readonly | 8937 | 9.0.98 | sessions in files, writes off (the default) |
| session-nopartial | 8938 | 9.0.98 | writes and sessions in files, `allowPartialPut=false` |
| put-memory-sessions | 8939 | 9.0.98 | writes and partial PUT, sessions in memory (the default) |

[configure.sh](configure.sh) sets each one up on the official image.

## Running it

```sh
docker compose -f test/labs/tomcat/compose.yaml up -d --build
python3 test/labs/tomcat/probe.py "$(which yawast)"
docker compose -f test/labs/tomcat/compose.yaml down
```

`probe.py` runs a full scan of each service (`--level intrusive`) and prints
what yawast found: Tomcat's version and the stack profile, version banners,
release notes, the consoles and any default credentials, JSP upload, the
files the scan left on the server (looked for in the container), the
examples application, directory listings, Struts samples, and every rule
reported. On managers-strong it then signs in as `admin`: the scan's
guesses (four per username, below Tomcat's LockOutRealm limit of five) must
not lock the account. It exits non-zero when anything differs from
`expected.json`.

Wait five minutes between runs: the LockOutRealm counts failures over five
minutes, and two scans in a row can make five for `admin` (the probe's own
sign-in afterwards clears the count only when it succeeds).

## Results

As of yawast 0.16.0 in development:

| | current | put-vuln | put-fixed | managers | managers-strong | hardened |
|---|---|---|---|---|---|---|
| Version | 11.0.29, current | 8.5.20, unsupported | 8.5.23, unsupported | 9.0.124, current | 9.0.124, current | - |
| Version banner, release notes | yes | yes | yes | yes | yes | - |
| Stack | Tomcat, Java | Tomcat, Java | Tomcat, Java | Tomcat, Java | Tomcat, Java | Tomcat, Java |
| Manager, Host Manager exposed | - | - (403) | - (403) | yes | yes | - |
| Default credentials | - | - | - | `tomcat`/`s3cret`, both consoles | - (`admin` still signs in) | - |
| JSP upload | - | trailing slash (CVE-2017-12617) | - | - | - | - |
| Files left | - | the evidence JSP | - | - | - | - |
| Examples application | - | yes | yes | - | - | - |
| Directory listing | - | - | - | `/files/` | - | - |
| Struts showcase | - | - | - | 3 pages | - | - |

What the lab found and fixed:

- **The stack profile** didn't identify Tomcat from its error pages (Tomcat
  sends no Server header): on a stock Tomcat it was empty. Its error pages
  identify Tomcat and Java now, firm, so they exclude nothing: Tomcat is
  often behind another server, and the probes that make these pages run
  while the crawl is still finding what the rest of the site runs (xenon's
  integration test caught the scan skipping PHP and ASP.NET paths when they
  were certain).
- **The version banner** was reported twice (the soft-404 probe and Tomcat's
  unknown-verb probe). Each banner is one finding now, whichever probes
  show it; different banners (a proxy's and Tomcat's) are still reported
  apart.
- **Directory listings** weren't recognized on Tomcat 9 and later, which
  encode the slashes in the title (`Directory Listing For [&#47;files&#47;]`).
- **Tomcat's documentation**, deployed by default on older Tomcat, made
  about a dozen false positives: the manual's example exceptions, LDAP
  names, Oracle errors, and private addresses were reported as the site's
  errors and internal addresses, and a Java stack frame
  (`at x.Y(Native Method)`) as ASP.NET. Pages of the manual
  (`<title>Apache Tomcat 8 (8.5.23) - ...`) aren't searched for those now,
  and Java-only frames don't match the ASP.NET rule.
- **The examples application** wasn't reported: `app.tomcat.examples` is
  new (its Sessions Example sets any session attribute).
- **Internal addresses** that are the scanner's own (a page echoing the
  requester's address, scanned from inside the network) aren't reported.

Confirmed as working, with nothing to fix: default credentials on both
consoles; no credential finding, and no lockout, with strong passwords;
403 consoles not reported; JSP upload found on 8.5.20 and not on 8.5.23;
the version from error pages, and unsupported 8.5; release notes; Struts
samples; nothing Tomcat-specific on the hardened server. On Linux, Tomcat
8.5.23 stores the Windows-only names (`x.jsp%20`, `x.jsp::$DATA`) as plain
files, which it doesn't run: the check deletes each one, and the access log
shows every deletion succeed.

Findings on these servers that are real: the examples application's
`CookieExample` shows a stack trace for a probe, its forms have no CSRF
tokens, and its `snoop.jsp` shows the requester's address (here Docker's
gateway, 172.18.0.1, which on macOS isn't one of the scanner's interfaces,
so it's reported).

## CVE-2025-24813

| service | found |
|---|---|
| session-put-9, session-put-10, session-put-11 | certain: the session loaded |
| the three fixed releases | - |
| session-readonly, session-nopartial, put-memory-sessions | - |

- A partial PUT to `/x/session` writes its body to `.x.session` in the
  application's work directory, where `FileStore` keeps sessions, and then
  fails with 409, as `/x/` doesn't exist: the vulnerable write happens
  first, so the check doesn't need the PUT to succeed, and nothing is
  stored in the web root. Nuclei's template PUTs `/x.session` instead,
  which also stores that file in the web root.
- The written session holds only what `StandardSession.doReadObject`
  reads (two Longs, an Integer, two Booleans, a Long, the ID, and an
  Integer 0 for no attributes; checked against the 9.0.98 bytecode, and the
  bytes against Java's own `ObjectOutputStream` in a unit test). Requested
  with its ID, the shop page starts no new session; with an ID that has no
  file, it does. Nothing that could run is sent: an exploit puts a gadget
  chain where these values are.
- The written session lasts a minute: Tomcat expires it and deletes its
  file at its next background pass. Every file the scans wrote was gone
  within three minutes.
- The fixed releases give the temporary file a random name: the PUT still
  fails with 409, and the session isn't found.
- With sessions in memory (put-memory-sessions), the vulnerable release
  still writes `.x.session`, but nothing reads it: not exploitable this
  way, and not reported. The file stays until Tomcat restarts, as Tomcat
  marks it delete-on-exit.

## Gaps

- **CVE-2025-24813 needs a page that starts a session** to show the load
  (a crawled page that set `JSESSIONID`): an application whose crawled
  pages don't use sessions isn't tested. Nuclei's template instead sends a
  gadget that makes a DNS lookup and waits for it, which needs a callback
  server (and runs the gadget). The advisory's other impacts (reading or
  changing uploaded files through the same names) aren't tested.
- **CVE-2019-0232** (`apps.tomcat.cgi`, the CGI servlet passing arguments to
  Windows batch files) and the Windows variants of CVE-2017-12615 (a
  trailing space, `::$DATA`) need Tomcat on Windows, which Linux containers
  can't run. xenon simulates them.
