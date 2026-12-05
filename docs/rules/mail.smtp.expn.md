---
layout: doc
title: "Mail Server Answers EXPN"
permalink: /rules/mail.smtp.expn/
section: reference
rule: mail.smtp.expn
description: "The server expands mailing lists and aliases in reply to EXPN, disclosing their members' addresses."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.smtp.expn</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a></p>

## What it means

The server expands mailing lists and aliases in reply to EXPN, disclosing their members' addresses.

## How to fix it

Disable EXPN.

## How yawast finds it

The [`mail.smtp`](/checks/#mail.smtp) check (SMTP service): Inspects a mail server's SMTP service: STARTTLS (missing or failing), authentication offered without TLS, VRFY and EXPN, and its greeting and extensions. It runs at the safe level.

## References

- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

## Related findings

- [Mail Server Offers Login Without TLS](/rules/mail.smtp.auth-plaintext/) (`mail.smtp.auth-plaintext`)
- [Mail Server Does Not Offer STARTTLS](/rules/mail.smtp.no-starttls/) (`mail.smtp.no-starttls`)
- [Mail Server's STARTTLS Fails](/rules/mail.smtp.starttls-failed/) (`mail.smtp.starttls-failed`)
- [Mail Server Answers VRFY](/rules/mail.smtp.vrfy/) (`mail.smtp.vrfy`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
