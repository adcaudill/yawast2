---
layout: doc
title: "Mail Server Does Not Offer STARTTLS"
permalink: /rules/mail.smtp.no-starttls/
section: reference
rule: mail.smtp.no-starttls
description: "The mail server does not offer STARTTLS, so mail sent to it crosses the network unencrypted, readable and modifiable by anyone on the path."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.smtp.no-starttls</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/319.html">CWE-319</a></p>

## What it means

The mail server does not offer STARTTLS, so mail sent to it crosses the network unencrypted, readable and modifiable by anyone on the path. It also cannot meet an MTA-STS or DANE policy.

## How to fix it

Enable STARTTLS with a certificate for the server's host name.

## How yawast finds it

The [`mail.smtp`](/checks/#mail.smtp) check (SMTP service): Inspects a mail server's SMTP service: STARTTLS (missing or failing), authentication offered without TLS, VRFY and EXPN, and its greeting and extensions. It runs at the safe level.

## References

- [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

## Related findings

- [Mail Server Offers Login Without TLS](/rules/mail.smtp.auth-plaintext/) (`mail.smtp.auth-plaintext`)
- [Mail Server Answers EXPN](/rules/mail.smtp.expn/) (`mail.smtp.expn`)
- [Mail Server's STARTTLS Fails](/rules/mail.smtp.starttls-failed/) (`mail.smtp.starttls-failed`)
- [Mail Server Answers VRFY](/rules/mail.smtp.vrfy/) (`mail.smtp.vrfy`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
