---
layout: doc
title: "Email Header Injection"
permalink: /rules/inject.email-header/
section: reference
rule: inject.email-header
description: "A form that sends email writes one of its fields (the sender's address or name, or the subject) into the email's headers without removing line breaks."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.email-header</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/93.html">CWE-93</a></p>

## What it means

A form that sends email writes one of its fields (the sender's address or name, or the subject) into the email's headers without removing line breaks. A line break and a Cc header in that field sent the email to an address the scan chose. Anyone can do the same to send email of their own choosing from the site's mail server, to any recipients, with headers and a body of their own: spam and phishing that pass the site's SPF and DKIM checks, and mail that looks like it came from the site.

## How to fix it

Reject line breaks (CR and LF) in any value that goes into an email header, and validate addresses as single addresses. Send mail with a library that builds headers itself (PHPMailer, Symfony Mailer, Python's email package) rather than passing headers to PHP's mail() or a sendmail command; put the visitor's address in Reply-To, never From.

## How yawast finds it

The [`inject.email-header`](/checks/#inject.email-header) check (Email header injection): Submits forms that send email with a line break and a Cc header naming an address of the scan's inbox in the address, name, and subject fields, and reports a field whose Cc the email arrived with. Needs an inbox (auth.inbox) with plus-addressing or oob. It runs at the intrusive level.

## References

- [OWASP - Testing for IMAP SMTP Injection](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/10-Testing_for_IMAP_SMTP_Injection)
- [CWE-93 - Improper Neutralization of CRLF Sequences](https://cwe.mitre.org/data/definitions/93.html)
- [CWE-93](https://cwe.mitre.org/data/definitions/93.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
