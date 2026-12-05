---
layout: doc
title: "Mail Server's STARTTLS Fails"
permalink: /rules/mail.smtp.starttls-failed/
section: reference
rule: mail.smtp.starttls-failed
description: "The mail server offers STARTTLS but the TLS handshake fails (no protocol or cipher in common with a modern client, or a broken configuration)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.smtp.starttls-failed</code> <span class="badge sev-medium">medium</span></p>

## What it means

The mail server offers STARTTLS but the TLS handshake fails (no protocol or cipher in common with a modern client, or a broken configuration). Senders then fall back to plaintext, or defer the mail if a policy requires TLS.

## How to fix it

Fix the server's TLS configuration (see the TLS findings for the host).

## How yawast finds it

The [`mail.smtp`](/checks/#mail.smtp) check (SMTP service): Inspects a mail server's SMTP service: STARTTLS (missing or failing), authentication offered without TLS, VRFY and EXPN, and its greeting and extensions. It runs at the safe level.

## Related findings

- [Mail Server Offers Login Without TLS](/rules/mail.smtp.auth-plaintext/) (`mail.smtp.auth-plaintext`)
- [Mail Server Answers EXPN](/rules/mail.smtp.expn/) (`mail.smtp.expn`)
- [Mail Server Does Not Offer STARTTLS](/rules/mail.smtp.no-starttls/) (`mail.smtp.no-starttls`)
- [Mail Server Answers VRFY](/rules/mail.smtp.vrfy/) (`mail.smtp.vrfy`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
