---
layout: doc
title: "Emailed Sign-in Code in the Site's Own Answer"
permalink: /rules/auth.email-code.in-response/
section: reference
rule: auth.email-code.in-response
description: "The site's answer to the password held the code it had just emailed (in a page, or an API's JSON)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.email-code.in-response</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/201.html">CWE-201</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/287.html">CWE-287</a></p>

## What it means

The site's answer to the password held the code it had just emailed (in a page, or an API's JSON). Whoever has the password reads the code there, and needs no access to the mailbox: the second factor is no factor.

## How to fix it

Never send the code to the browser. Keep it on the server, hashed, and compare what the user enters with it there.

## How yawast finds it

The [`auth.email-code`](/checks/#auth.email-code) check (Emailed sign-in codes): With an account the scan registered whose sign-in emails a code after the password: looks for the code in the site's answers; enters none, a wrong one, a used one, another sign-in's, and one a newer replaced; tries the password alone by other ways in; and enters thirty wrong codes at one prompt (or, where that ends the sign-in, at once, and over several sign-ins), then the emailed one. Needs register: and an inbox. It runs at the intrusive level.

## References

- [OWASP Multifactor Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html)
- [CWE-201](https://cwe.mitre.org/data/definitions/201.html)
- [CWE-287](https://cwe.mitre.org/data/definitions/287.html)

## Related findings

- [No Limit on Guessing an Emailed Sign-in Code](/rules/auth.email-code.no-limit/) (`auth.email-code.no-limit`)
- [Emailed Sign-in Code Not Tied to Its Sign-in](/rules/auth.email-code.not-bound/) (`auth.email-code.not-bound`)
- [Emailed Sign-in Code Works Twice](/rules/auth.email-code.reusable/) (`auth.email-code.reusable`)
- [Emailed Code Works After a New One Is Sent](/rules/auth.email-code.superseded/) (`auth.email-code.superseded`)
- [Second-Factor Code Not Checked](/rules/auth.mfa.code-not-checked/) (`auth.mfa.code-not-checked`)
- [Limit on Wrong Codes Got Around](/rules/auth.mfa.limit-bypass/) (`auth.mfa.limit-bypass`)
- [Second Factor Not Asked For by Another Way In](/rules/auth.mfa.other-way-in/) (`auth.mfa.other-way-in`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
