---
layout: doc
title: "Mail Server Offers Login Without TLS"
permalink: /rules/mail.smtp.auth-plaintext/
section: reference
rule: mail.smtp.auth-plaintext
description: "The server offers authentication (AUTH) before STARTTLS, so a client that logs in without upgrading sends its credentials in plaintext."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.smtp.auth-plaintext</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/319.html">CWE-319</a></p>

## What it means

The server offers authentication (AUTH) before STARTTLS, so a client that logs in without upgrading sends its credentials in plaintext. On an MX host (port 25), authentication is rarely needed at all.

## How to fix it

Offer AUTH only after STARTTLS (Postfix smtpd_tls_auth_only = yes; Exim auth_advertise_hosts), or not on port 25.

## How yawast finds it

The [`mail.smtp`](/checks/#mail.smtp) check (SMTP service): Inspects a mail server's SMTP service: STARTTLS (missing or failing), authentication offered without TLS, VRFY and EXPN, and its greeting and extensions. It runs at the safe level.

## References

- [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

## Related findings

- [Mail Server Answers EXPN](/rules/mail.smtp.expn/) (`mail.smtp.expn`)
- [Mail Server Does Not Offer STARTTLS](/rules/mail.smtp.no-starttls/) (`mail.smtp.no-starttls`)
- [Mail Server's STARTTLS Fails](/rules/mail.smtp.starttls-failed/) (`mail.smtp.starttls-failed`)
- [Mail Server Answers VRFY](/rules/mail.smtp.vrfy/) (`mail.smtp.vrfy`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
