---
layout: doc
title: "STARTTLS Command Injection"
permalink: /rules/tls.starttls.injection/
section: reference
rule: tls.starttls.injection
description: "The server ran a command that was sent in plain text together with STARTTLS, answering it after the TLS handshake as if the client had sent it encrypted (CVE-2011-0411 and its kin)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>tls.starttls.injection</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/74.html">CWE-74</a></p>

## What it means

The server ran a command that was sent in plain text together with STARTTLS, answering it after the TLS handshake as if the client had sent it encrypted (CVE-2011-0411 and its kin). A man in the middle can add commands to the plain-text part of a victim's connection and have them run in the victim's encrypted session, for example to have a mail server deliver a copy of a message, or to capture credentials.

## How to fix it

Update the server: after STARTTLS it must discard anything it has already read, as fixed releases do (Postfix 2.7.3 and later, Cyrus IMAP 2.4.7, Pure-FTPd 1.0.30, and others).

## How yawast finds it

The [`tls.starttls-injection`](/checks/#tls.starttls-injection) check (STARTTLS command injection): Sends a harmless command in the same packet as STARTTLS and checks whether the server answers it over TLS (CVE-2011-0411). SMTP, LMTP, IMAP, POP3, FTP, NNTP, and ManageSieve. It runs at the safe level.

## References

- [Plaintext command injection in multiple implementations of STARTTLS (CERT VU#555316)](https://www.kb.cert.org/vuls/id/555316)
- [CWE-74](https://cwe.mitre.org/data/definitions/74.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
