---
layout: doc
title: Compliance (PCI DSS, OWASP ASVS, NIST SP 800-53, OWASP Top 10, CWE Top 25)
permalink: /compliance/
description: How yawast frames its findings by a compliance scheme's requirements, PCI DSS v4.0.1, OWASP ASVS 5.0, NIST SP 800-53 Rev. 5, the OWASP Top 10, the CWE Top 25, and the OWASP API Security Top 10.
lede: "`--compliance pci-dss`, `asvs`, `nist-800-53`, `owasp-top10`, `owasp-top10-2021`, `cwe-top25`, or `owasp-api` adds a section to the report that groups findings by the requirements or categories they may fail."
---

Some teams need findings framed by a standard: an assessor asks which
PCI DSS requirements a site may be failing, not which rules fired. With
`--compliance pci-dss`, the report adds a section listing each requirement
yawast knows about, and what the scan showed of it:

| Status | Meaning |
|---|---|
| potential violation | findings the requirement covers, linked |
| no findings | a check that tests the requirement ran and found nothing: only what it tests, never proof the requirement is met |
| not tested | none of the checks that test it ran (not selected, opt-in, or above `--level`) |
| not testable by yawast | an external scan can't observe it (storage, logging, policy), or yawast doesn't test it |

```sh
yawast scan https://shop.example.com/ --compliance pci-dss
yawast scan https://shop.example.com/ --level intrusive --enable network.ports \
  --config register.yaml --compliance pci-dss --format html -o pci.html
```

Every rule also carries its requirements in JSON reports (`compliance` on
each rule: `{"pci-dss": ["4.2.1"]}`) and as SARIF tags (`pci-dss:4.2.1`),
with or without `--compliance`.

A scan can't establish compliance: PCI DSS is assessed by a QSA, and its
quarterly external scans (11.3.2) by an Approved Scanning Vendor, which
yawast isn't. Findings are potential violations to confirm.

## OWASP ASVS

`--compliance asvs` frames the report by the 345 requirements of OWASP ASVS
5.0.0, each named with its level (L1, L2, L3), so a team working to a level
sees what the scan showed of it:

```sh
yawast scan https://app.example.com/ --compliance asvs --format html -o asvs.html
yawast scan https://app.example.com/ --level intrusive --config login.yaml \
  --compliance asvs --format json -o asvs.json
```

ASVS is written for review of the code and documentation as well as testing
from outside: about half of it (documentation, logging, cryptographic
internals, process) is out of any scanner's reach, and listed as not
testable by yawast, with a note saying why. Of the rest, a signed-in scan
(`--config` or `--login-user`) at `--level intrusive` covers the most:
sessions, sign-in, password rules, access control, and the forms behind
sign-in. Rules carry their ASVS requirements as they do PCI DSS's
(`{"asvs": ["V3.4.1"]}`, and the SARIF tag `asvs:V3.4.1`).

## NIST SP 800-53

`--compliance nist-800-53` frames the report by the NIST SP 800-53 Rev.
5.2.0 controls an external scan can show a failure of: access enforcement
and information flow (AC-3, AC-4), lockout and session termination (AC-7,
AC-12), publicly accessible content (AC-22), configuration and least
functionality (CM-6, CM-7), authentication and authenticators (IA-2, IA-5,
IA-5(1), IA-11), transmission protection and cryptography (SC-8, SC-8(1),
SC-12, SC-13, SC-17), session authenticity (SC-23), secure DNS (SC-20),
flaw remediation (SI-2), input validation (SI-10), and error handling
(SI-11), among others, each with its NIST title:

```sh
yawast scan https://app.example.gov/ --compliance nist-800-53 --format html -o 800-53.html
yawast scan https://app.example.gov/ --level intrusive --config login.yaml \
  --enable network.ports --compliance nist-800-53 --format json -o 800-53.json
```

Most of SP 800-53 is policy, process, and internals no scan can observe, so
only controls an outside test can speak to are listed, with a few practices
(such as RA-5 vulnerability scanning and CA-8 penetration testing, which a
yawast scan supports) marked not testable. Rules carry their controls as
they do PCI DSS's (`{"nist-800-53": ["SC-8(1)"]}`, and the SARIF tag
`nist-800-53:SC-8(1)`). An assessment under SP 800-53A is an assessor's;
findings are potential failures to confirm.

## OWASP Top 10, CWE Top 25, and OWASP API Security Top 10

Three schemes are defined by weakness, not by control, and frame the
report by the categories its findings fall under:

| Scheme | `--compliance` | What |
|---|---|---|
| OWASP Top 10:2025 | `owasp-top10` | the ten categories, by the CWEs OWASP maps to each |
| OWASP Top 10:2021 | `owasp-top10-2021` | the same, for policies and contracts that still cite the 2021 edition |
| CWE Top 25 (2025) | `cwe-top25` | MITRE's 25 most dangerous weaknesses, in rank order |
| OWASP API Security Top 10:2023 | `owasp-api` | the ten API risks, by what each rule finds |

```sh
yawast scan https://app.example.com/ --compliance owasp-top10 --format html -o top10.html
yawast scan https://api.example.com/ --openapi openapi.json --compliance owasp-api --format sarif -o api.sarif
```

The Top 10 and the Top 25 come from the CWEs yawast's rules carry: a
category takes every rule with one of the CWEs OWASP (or MITRE) lists for
it, so a new rule is placed by its CWE, and rules whose CWEs the lists miss
(TLS, mail authentication, known CVEs as vulnerable components) are added by
family. A rule may fall under more than one category. The API Top 10 is
mapped by what each rule finds, since OWASP cites few CWEs for it.

None of the three is a standard a site passes: they rank risks. A category
without findings isn't shown to be free of its weaknesses. Some are mostly
beyond an external scan: memory safety in the server's own code (four of the
Top 25, listed as not testable; three more are seen only through known
vulnerabilities), and the API Top 10's business flows (API6), its inventory
of versions (API9), and its use of third-party APIs (API10, not testable).
Rules carry their categories in JSON and SARIF as they do the other
schemes' (`{"owasp-top10": ["A05"]}`, the SARIF tag `owasp-top10:A05`).

## What yawast tests (PCI DSS)

| Requirement | How |
|---|---|
| 1.4.2 Inbound traffic restricted | databases (MySQL, PostgreSQL, SQL Server, Oracle, MongoDB, Redis, Elasticsearch, CouchDB, Cassandra, Memcached) and remote desktops (RDP, VNC) reachable from the scan: the port scan, `--enable network.ports` |
| 2.2.2 Vendor default accounts | default credentials that sign in: products' documented defaults and a few generic accounts on sign-in forms (`--level intrusive`, one guess per account), Tomcat Manager, and databases that take no password or their default (the port scan) |
| 2.2.4 Only necessary functions | debug modes and toolbars, sample applications, status pages, risky methods, open proxies |
| 2.2.7 Administrative access encrypted | telnet, FTP, rlogin, rsh reachable: the port scan |
| 3.3.1 Sensitive authentication data not kept | card security codes (cvv, cvc, ...) in URLs, which logs keep |
| 3.4.1 PAN masked | full card numbers in pages (Luhn-checked, with real issuer prefixes, masked in the evidence) |
| 4.2.1 Strong cryptography in transit | SSL and TLS 1.0/1.1, weak ciphers, invalid or untrusted certificates, known TLS flaws; HTTP, forms posting over HTTP, mixed content; payment pages and card forms over HTTP |
| 6.2.4 Common attacks prevented | the injection, XSS, CSRF, access control, and request handling checks |
| 6.3.3 Known vulnerabilities patched | outdated and unsupported software, vulnerable JavaScript libraries, known CVEs confirmed |
| 6.4.3 Payment page scripts managed | payment pages (card fields, or a provider's embedded form) loading other sites' scripts without Subresource Integrity; each page's scripts listed in a `payment.scripts` observation, the inventory 6.4.3 asks for |
| 8.3.1 Authentication factors unreadable | passwords in URLs, cookies, or pages; cleartext mail authentication |
| 8.3.4 Lockout after 10 attempts | an account the scan registered (`register:`), signed in with 11 wrong passwords then the right one: intrusive, and never with an account yawast was given |
| 8.3.6 Passwords of 12 or more | the shortest password a sign-up or change form takes |
| 11.6.1 Payment page changes detected | payment pages without a Content-Security-Policy restricting scripts |

Not testable by yawast: 3.5.1 (stored PAN unreadable), 5.2.1
(anti-malware), 6.4.2 (a web application firewall: its presence shows when
it answers, its absence can't), 8.2.8 (a 15-minute idle timeout, which
needs an idle wait), 8.4.2 (MFA into the cardholder data environment),
10.2.1 (audit logs), and 11.3.2 (ASV scans).

Some requirements need more than the default scan: the port scan is
opt-in (`--enable network.ports`), the lockout test needs `--level
intrusive` and an account yawast registers, and the password length needs
a sign-up or password change form it can reach.

## Payment pages

A page is a payment page when it has card fields (`autocomplete` of
`cc-number`, `cc-csc`, or `cc-exp`, or card-like names), or loads a payment
provider's embedded form (Stripe, Braintree, Adyen, Square, PayPal,
Checkout.com, Authorize.net, Recurly, Spreedly). The providers' own
scripts aren't held to Subresource Integrity, as they change without notice
and say not to pin them; a Content-Security-Policy allow-list is the
control for them. Every other site's script without an integrity
attribute is reported: tag managers, analytics, and chat widgets beside a
card form are how skimmers get in.
