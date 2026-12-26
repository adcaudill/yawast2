---
layout: doc
title: Using yawast
permalink: /usage/
description: Run your first scan, choose checks and levels, and read the results.
lede: yawast has one command for each kind of target. Each runs the checks that apply and reports what it found.
redirect_from:
  - /sample/
---

> Only scan systems you own or have permission to test. yawast's active checks send attack payloads, as a penetration tester would.

## Commands

| Command | Scans | Guide |
|---|---|---|
| `yawast scan <url>` | A website: crawl, passive checks, injection testing, TLS, DNS | [Websites](/web/) |
| `yawast tls <host:port>` | Any TLS service, including STARTTLS (SMTP, IMAP, LDAP, PostgreSQL, ...) | [TLS services](/tls/) |
| `yawast dns <domain>` | A domain's DNS: records, CAA, DNSSEC, mail policies | [DNS](/dns/) |
| `yawast mail <domain>` | A domain's mail: MX, SPF, DMARC, DKIM, MTA-STS, DANE, each mail server | [Mail](/mail/) |
| `yawast ssh <host[:port]>` | An SSH server: software, known vulnerabilities, algorithms, host keys, sign-in methods, SSHFP | [SSH](/ssh/) |
| `yawast mcp` | Runs an MCP server for AI agents | [AI agents](/mcp/) |
| `yawast checks list` | Lists the checks (`--json` for machines) | [Checks](/checks/) |
| `yawast rules list` | Lists the kinds of finding | [Rules](/rules/) |
| `yawast report <report.json>` | Renders a saved JSON report in another format | [Output formats](/output/) |

## Your first scan

```sh
yawast scan https://staging.example.com
```

yawast follows the target's redirects (HTTP to HTTPS, `www`), crawls the site, works out its technology stack, and runs the checks that apply. Then it prints findings, most severe first, each with the evidence behind it:

```text
[HIGH] SQL Injection (inject.sqli)
    at:        GET https://staging.example.com/user?name=alice
    parameter: name (query)
    payload:   "' AND '2228'='2228  /  ' AND '2228'='2277"
    details:   context=string; technique=boolean-based
```

Each finding names its rule (`inject.sqli`). [`yawast rules list`](/rules/) describes each rule and how to fix it. After the findings come **observations**: facts about the target that are not problems, such as the software and versions it runs, its TLS configuration, and how much the crawl covered.

## Intrusiveness levels

`--level` sets how far yawast may go:

| Level | Allows |
|---|---|
| `passive` | Only the requests a browser would make. |
| `safe` (default) | Harmless probes: injection into GET parameters, requests for known paths. |
| `intrusive` | Probes that may change state or add load: POST form injection, time-based payloads (`--time-delay`), login attempts, request smuggling and desync probes a server waits on. |
| `dangerous` | Checks that confirm a vulnerability by triggering it, which can crash a service or leave it unstable even with a harmless payload. **Test and lab systems only.** yawast warns when it's used, and the report says so. `http.desync.confirm` uses it: it sends a request where a body belonged, which a front end that shares connections could pass to another visitor. |

```sh
yawast scan https://staging.example.com --level intrusive
```

Out-of-band checks (blind SSRF, command injection, and XXE, and Log4Shell) also need an interactsh server, which only `--oob` turns on; see [Out-of-band checks](/web/#out-of-band-checks).

Checks above the level are listed in the report as skipped, so a clean result is not mistaken for full coverage. [Levels](/levels/) lists the checks each level runs, and what each adds as the level rises.

### Requests yawast leaves alone

At every level, yawast avoids requests that look like they do harm beyond the test: deleting data, signing out, changing a password or email address, paying, sending invitations, or restarting or reconfiguring the server. It judges each request by its method (DELETE, including `_method` and `X-HTTP-Method-Override`), the words of its path, parameter names and action parameters (`action=delete`), its form's submit buttons and labels, an API operation's name and summary, a GraphQL mutation's name, and whether the page asks for confirmation before sending it. A few words in other languages count too (`löschen`, `supprimer`, `eliminar`). Links that look like this aren't followed, and forms and API requests that look like this aren't tested. A form with a destructive button beside another is sent with the other, and a field that sets who may see a record is left as it was while the rest of its form is tested. Each check that left something out says so in a note, naming the requests and why.

In an administration area, only forms that plainly add content are tested: the address ends in `add`, `new`, or `create`, names a kind of content (posts, pages, comments, tags, customers, products), and names nothing that sets the site up. The rest of the area's forms are left alone. So is any form that saves three or more existing records at once, wherever it is: each test would rewrite them all.

The filter goes by names, so it can't promise that nothing harmful is sent. Use `--exclude-url` for anything else a scan must never touch. On a disposable test system, `--destructive` lifts the filter, so these requests are crawled and tested like any other. Sign-out links are still avoided, since following them only ends the scan's own session.

### Records a scan leaves behind

At `--level intrusive` and above, every test of a form that creates something may create a record: a ticket, a comment, a book. yawast puts back the records it edits, but doesn't delete the ones it makes, and a full scan can leave **thousands** of them: a scan of BookStack made about 5,500 shelves, books, and chapters. Scan a test copy you can reset.

Where that's too many, `--max-records 25` stops testing a form or API endpoint once it has made about that many. **Tests past the limit aren't sent, so vulnerabilities can be missed**: with 25, half the tests of BookStack's forms weren't run. Each check that was cut short says so in a note, naming the forms and endpoints.

## Choosing checks

Every check has an ID (`inject.sqli`, `tls.certificate`, `http.headers`); see the [check reference](/checks/). Select them by pattern or tag:

```sh
yawast scan https://example.com --checks 'http.*'           # only HTTP checks
yawast scan https://example.com --tags injection             # only injection checks
yawast scan https://example.com --exclude 'discovery.crawl'  # everything but the crawl
```

Some checks are **opt-in** because they send many requests, or requests some networks object to. Examples are the wordlists, backup files, subdomain enumeration, browser-based DOM XSS confirmation, the open relay test, a scan of the host's 999 most common TCP ports (`network.ports`), probing which HTTP methods the server accepts (`http.methods.probe`), and asking hstspreload.org about the domain (`http.hsts.preload`, which sends the domain to a third party). Turn them on with `--enable`:

```sh
yawast scan https://example.com --enable discovery.backups
yawast scan https://example.com --enable 'discovery.wordlist.*'
```

## Testing one request

To ask about one URL or parameter without crawling the site, give the request and select the check. The target's query parameters, and a body given with `--data`, are tested directly:

```sh
# Is the id parameter injectable?
yawast scan 'https://shop.example.com/item.php?id=7' --checks inject.sqli --param id

# A JSON API: body fields are tested as non-idempotent, so at --level intrusive
yawast scan https://app.example.com/api/search --data '{"q":"x","limit":10}' --checks 'inject.*' --level intrusive
```

`--param` limits testing to the named parameters. JSON fields are named by path, such as `filter.limit`.

## Being a good neighbor

| Option | Default | Effect |
|---|---|---|
| `--rate` | 20 | Maximum requests per second (0 for unlimited). |
| `--max-pages` | 1000 | Pages to crawl. The report notes when the limit was reached. |
| `--max-records` | 0 (no limit) | About how many records to make through each form or API endpoint. Tests past it aren't sent; the report notes which. |
| `--max-time` | none | Abort the scan after this long, keeping what was found. |
| `--timeout` | 15s | Per-request timeout. |
| `--concurrency` | 4 | Checks run in parallel; when fewer are left, those that remain test several inputs at once. One that waits (for an email, or the next one-time code) gives its place up, and those that test accounts of their own run beside the rest. With 1, checks run one at a time. |
| `--proxy` | | Send HTTP traffic through a proxy such as Burp (`http://127.0.0.1:8080`) or SOCKS5. |
| `-H`, `--cookie`, `--user-agent` | | Extra headers, a session cookie, and the User-Agent. The default User-Agent is a current Chrome one with `yawast/<version> (like YAWAST/0.11.0/PY)` in it, the pattern every YAWAST release has used. |

## Output

The default is readable text, colored in a terminal. For machines, use `--format json`, `jsonl` (streaming events), or `sarif`; for a report to read or share, `--format html` (or `pdf`); and `-o` to write a file. [Output formats](/output/) describes each one, and [CI pipelines](/ci/) shows how to use them. To frame the findings by PCI DSS's requirements, add `--compliance pci-dss`; for OWASP ASVS or NIST SP 800-53, `--compliance asvs` or `--compliance nist-800-53`; for the OWASP Top 10, the CWE Top 25, or the OWASP API Security Top 10, `--compliance owasp-top10` (or `owasp-top10-2021`), `cwe-top25`, or `owasp-api` ([Compliance](/compliance/)).

## Exit codes

| Code | Meaning |
|---|---|
| `0` | The scan ran. No finding reached `--fail-on`, if it was given. |
| `1` | A finding at or above `--fail-on` (`info`, `low`, `medium`, `high`, `critical`). |
| `2` | A usage or runtime error, including an unreachable target. |

## All options

`yawast <command> --help` lists every option with its default.
