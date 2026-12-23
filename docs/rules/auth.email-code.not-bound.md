---
layout: doc
title: "Emailed Sign-in Code Not Tied to Its Sign-in"
permalink: /rules/auth.email-code.not-bound/
section: reference
rule: auth.email-code.not-bound
description: "The code emailed for one sign-in signed in another, begun in another browser."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.email-code.not-bound</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/287.html">CWE-287</a></p>

## What it means

The code emailed for one sign-in signed in another, begun in another browser. Someone with the password who leaves a sign-in open at the prompt can use a code the user asked for themselves, tricked out of them or seen; the user has no sign that it was used elsewhere.

## How to fix it

Keep each code with the sign-in it was sent for (its session on the server), and accept it only there.

## How yawast finds it

The [`auth.email-code`](/checks/#auth.email-code) check (Emailed sign-in codes): With an account the scan registered whose sign-in emails a code after the password: looks for the code in the site's answers; enters none, a wrong one, a used one, another sign-in's, and one a newer replaced; tries the password alone by other ways in; and enters thirty wrong codes at one prompt (or, where that ends the sign-in, at once, and over several sign-ins), then the emailed one. Needs register: and an inbox. It runs at the intrusive level.

## References

- [OWASP ASVS 5.0 - V6.6.2](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x15-V6-Authentication.md)
- [CWE-287](https://cwe.mitre.org/data/definitions/287.html)

## Related findings

- [Emailed Sign-in Code in the Site's Own Answer](/rules/auth.email-code.in-response/) (`auth.email-code.in-response`)
- [No Limit on Guessing an Emailed Sign-in Code](/rules/auth.email-code.no-limit/) (`auth.email-code.no-limit`)
- [Emailed Sign-in Code Works Twice](/rules/auth.email-code.reusable/) (`auth.email-code.reusable`)
- [Emailed Code Works After a New One Is Sent](/rules/auth.email-code.superseded/) (`auth.email-code.superseded`)
- [Second-Factor Code Not Checked](/rules/auth.mfa.code-not-checked/) (`auth.mfa.code-not-checked`)
- [Limit on Wrong Codes Got Around](/rules/auth.mfa.limit-bypass/) (`auth.mfa.limit-bypass`)
- [Second Factor Not Asked For by Another Way In](/rules/auth.mfa.other-way-in/) (`auth.mfa.other-way-in`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
