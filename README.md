# yawast2

A web application security scanner built for automation: CI pipelines and AI
agents first, humans too. It is a redesign and rewrite in Go of
[yawast-ng](https://github.com/adcaudill/yawast-ng).

**Website and documentation: [yawast.com](https://yawast.com)** (source in
[`docs/`](docs/); developer documentation is in [`dev-docs/`](dev-docs/)).

> **Status:** under active development. Coverage includes server- and
> client-side injection (with out-of-band testing), authentication, sessions,
> and access control (signed in, with several accounts), APIs (OpenAPI,
> GraphQL, SOAP), request smuggling, WebSockets, sensitive files, headers,
> cookies, CORS, known vulnerabilities, outdated software, DNS, SSH, and TLS
> (for HTTPS and any other TLS service, including STARTTLS).

## Highlights

- **Targeted scans.** Select checks by ID pattern, tag, or intrusiveness level, and
  test one request's parameters directly (`--data`, `--param`), without a crawl.
- **For agents.** `yawast mcp` serves the same scans to AI agents over the Model
  Context Protocol, within limits set by whoever runs it.
- **Structured output.** JSON (versioned schema), streaming JSONL, SARIF, HTML,
  Markdown, JUnit XML, and text; reports framed by PCI DSS, OWASP ASVS, NIST
  SP 800-53, the OWASP Top 10s, and the CWE Top 25 (`--compliance`).
  Findings (problems) are kept apart from observations (the technologies and
  versions in use, allowed methods, third-party scripts, crawl coverage), so
  an inventory never fails a build.
- **CI-friendly.** Stable rule IDs and finding fingerprints; `--fail-on` exit codes;
  a config file, ignore rules with expiry dates, and baselines, so builds fail
  only on new findings; URL scoping; a GitHub Action and container images.
- **Active testing.** Injection checks run against discovered parameters, gated
  by an explicit intrusiveness level, with a safety filter that holds back
  requests that look destructive.
- **Signed-in scans.** Forms, tokens, OAuth2, Digest and NTLM, recorded
  sign-ins, passkeys, and TOTP; several accounts with roles; lost sessions
  restored automatically.
- **Single static binary.** No runtime dependencies.

## Usage

Install with Homebrew (macOS and Linux), download a release from the
[releases page](https://github.com/adcaudill/yawast2/releases) (the macOS
binaries are signed and notarized), use the container image, or build from
source:

```sh
brew install adcaudill/tap/yawast
docker run --rm ghcr.io/adcaudill/yawast scan https://example.com
go install github.com/adcaudill/yawast2/cmd/yawast@latest

yawast scan https://example.com
yawast scan https://example.com --checks 'http.*' --format sarif -o results.sarif
yawast scan https://staging.example.com --level intrusive --fail-on medium

# Test one request's parameters, without crawling the site: a query
# parameter, or a POST or JSON body (non-idempotent: --level intrusive):
yawast scan 'https://shop.example.com/item.php?id=7' --checks inject.sqli --param id
yawast scan https://app.example.com/api/search --data '{"q":"x","limit":10}' --checks 'inject.*' --level intrusive

# Full active testing (POST forms, time-based payloads, login enumeration)
# with a known account to improve user-enumeration coverage:
yawast scan https://staging.example.com --level intrusive --username jdoe

# Outdated-software checks use an embedded snapshot of adcaudill/current_versions;
# use the newest data instead (or a file/URL):
yawast scan https://example.com --versions latest

# Crawl more of a large site (default 1000 pages; the report notes when the
# limit was reached):
yawast scan https://example.com --max-pages 5000

# Opt-in checks are off by default because they send many requests; for
# example, backup files (page.php.bak, /backup.zip, ...) of every crawled page:
yawast scan https://example.com --enable discovery.backups

# Authenticated scan: sign in through the headless browser first (HTML
# forms and script-driven sign-ins both work); the session goes with every
# request, and is redacted from the report:
YAWAST_LOGIN_PASSWORD='…' yawast scan https://app.example.com --login-user alice@example.com

# JavaScript applications (pages rendered in the browser) are loaded in
# headless Chrome or Chromium when one is installed, so their links and
# forms are tested too; --render always|never overrides the detection:
yawast scan https://app.example.com --render always

# Probes the identified stack rules out are skipped (no .php guesses on an
# ASP.NET site, no Windows payloads on Linux; the report notes each skip).
# Declare what the scan cannot see behind a CDN, or turn filtering off:
yawast scan https://example.com --assume php,linux
yawast scan https://example.com --stack off

# DOM-based XSS is found by static analysis of page scripts by default;
# confirming it in headless Chrome (or Chromium) is opt-in:
yawast scan https://example.com --enable inject.dom.browser

# PHP-FPM CVE-2019-11043 detection crashes vulnerable workers, so it is opt-in
# (and intrusive):
yawast scan https://staging.example.com --level intrusive --enable apps.php-fpm

# TLS checks connect directly (never through --proxy), enumerate protocols,
# cipher suites, and key exchange with their own ClientHellos, and validate
# certificates against Mozilla's root store (embedded);
# use the system's store for private PKI, and skip revocation lookups
# (which contact the CA) offline:
yawast scan https://intranet.example --trust-store system --exclude tls.revocation

# Any other TLS service: direct TLS on a port, or upgraded with STARTTLS
# (smtp, lmtp, imap, pop3, ftp, nntp, sieve, ldap, xmpp, xmpp-server, postgres,
# mysql, rdp). For SMTP, the
# mail domain's MTA-STS, DANE, and TLS-RPT are checked too. Mail servers
# often limit new TLS sessions, so go slowly:
yawast tls imap.example.com:993
yawast tls mx1.example.com --starttls smtp --rate 0.5

# A domain's mail security: MX records, SPF, DMARC, DKIM (at common
# selectors, plus any you name), MTA-STS, TLS-RPT, and DANE:
yawast mail example.com --dkim-selector s2024
# Every MX host's SMTP service and TLS are checked too (hosted providers'
# TLS only with --mx-tls all), and so are the submission, IMAP, and POP3
# endpoints the domain publishes; the open relay test is opt-in and
# intrusive, and never sends a message:
yawast mail example.com --level intrusive --enable mail.open-relay

# An SSH server, without signing in: its software and version with that
# version's known vulnerabilities (regreSSHion, Terrapin, and others), its
# algorithms and host keys, how it lets users sign in, and SSHFP records:
yawast ssh bastion.example.com
yawast ssh git.example.com:2222

# A domain's DNS alone (records, CAA, DNSSEC, MTA-STS, DANE), without a web
# scan:
yawast dns example.com

# DNS checks use the system's resolvers by default; SRV and subdomain
# enumeration are opt-in:
yawast scan https://example.com --dns-server 9.9.9.9 --enable dns.subdomains,dns.srv

# Content discovery with yawast-ng's wordlists (~35,000 requests), or your own:
yawast scan https://example.com --enable 'discovery.wordlist.*'
yawast scan https://example.com --enable discovery.wordlist.dirs --dirs-wordlist ./dirs.txt

yawast checks list          # available checks (add --json for machines)
yawast rules list           # kinds of findings yawast can report
```

### Intrusiveness levels

| Level       | What it allows                                                     |
|-------------|--------------------------------------------------------------------|
| `passive`   | Only requests a browser would make.                                |
| `safe`      | Harmless probes, e.g. injection into GET parameters. **Default.**  |
| `intrusive` | Probes that may change state or add load: POST form injection, time-based payloads (`--time-delay`), login attempts. |
| `dangerous` | Checks that confirm a vulnerability by triggering it, which can crash a service even with a harmless payload. **Test and lab systems only**; yawast warns, and the report says so. |

Only scan systems you are authorized to test.

### AI agents (MCP)

`yawast mcp` is an MCP server on stdio. Agents can list checks, rules, and
options, run scans (from one check against one parameter to a full scan), and
read the results. For example, they can ask whether a parameter is injectable,
or which algorithms a server's certificate chain uses:

```sh
# Claude Code; the flags limit every scan the agent runs:
claude mcp add yawast -- yawast mcp --allow-target '*.staging.example.com' --max-level safe
```

- `--allow-target` (repeatable: host name patterns or CIDR networks) limits
  which targets agents may scan. Without it, any target is allowed.
- `--max-level` caps the intrusiveness level, and `--max-scans` limits how
  many scans run at once.
- Options that read local files or URLs, choose executables, set the proxy, or
  set the request rate (`--proxy`, `--rate`, `--versions`, wordlists, and the
  like) can only be set on `yawast mcp`'s command line. Agent-settable options
  given there are defaults for every scan.
- Signing in (`--login-*`) is not available to agents.

Tools: `list_checks`, `list_rules`, `explain_rule`, `list_options`, `scan`,
`get_scan`, `get_results`, `get_finding`, `list_scans`, `cancel_scan`. Scans
run in the background. `scan` waits up to `wait_seconds` for the results,
then returns a `scan_id` to poll with `get_scan`.

### Exit codes

| Code | Meaning                                             |
|------|-----------------------------------------------------|
| 0    | Scan completed; no findings at or above `--fail-on` |
| 1    | Findings at or above `--fail-on`                    |
| 2    | Usage error, or the scan could not run              |

## Development

```sh
make build        # bin/yawast
make test         # unit and integration tests
make lint         # golangci-lint, at the version CI runs (.golangci-version)
make integration  # just the xenon scans (in-process, HTTP and HTTPS)
make xenon        # run xenon in Docker, then: make integration-external
```

See [dev-docs/architecture.md](dev-docs/architecture.md) for the design, including how
to write checks and how active injection works.

## License

MIT. See [LICENSE](LICENSE). Embedded third-party data is listed in
[THIRD_PARTY.md](THIRD_PARTY.md) with its own terms.
