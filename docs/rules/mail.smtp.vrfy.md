---
layout: doc
title: "Mail Server Answers VRFY"
permalink: /rules/mail.smtp.vrfy/
section: reference
rule: mail.smtp.vrfy
description: "The server confirms whether an address exists in reply to VRFY, which lets anyone list valid users (for phishing, spam, and password guessing)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.smtp.vrfy</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/204.html">CWE-204</a></p>

## What it means

The server confirms whether an address exists in reply to VRFY, which lets anyone list valid users (for phishing, spam, and password guessing).

## How to fix it

Disable VRFY (Postfix disable_vrfy_command = yes; Exim acl_smtp_vrfy = deny).

## How yawast finds it

The [`mail.smtp`](/checks/#mail.smtp) check (SMTP service): Inspects a mail server's SMTP service: STARTTLS (missing or failing), authentication offered without TLS, VRFY and EXPN, and its greeting and extensions. It runs at the safe level.

## References

- [CWE-204](https://cwe.mitre.org/data/definitions/204.html)

## Related findings

- [Mail Server Offers Login Without TLS](/rules/mail.smtp.auth-plaintext/) (`mail.smtp.auth-plaintext`)
- [Mail Server Answers EXPN](/rules/mail.smtp.expn/) (`mail.smtp.expn`)
- [Mail Server Does Not Offer STARTTLS](/rules/mail.smtp.no-starttls/) (`mail.smtp.no-starttls`)
- [Mail Server's STARTTLS Fails](/rules/mail.smtp.starttls-failed/) (`mail.smtp.starttls-failed`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
