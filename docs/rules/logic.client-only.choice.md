---
layout: doc
title: "Value Accepted That Was Never Offered"
permalink: /rules/logic.client-only.choice/
section: reference
rule: logic.client-only.choice
description: "The page offers a list to choose from, or the API's description names the values a field takes, but the server takes any: one that isn't among them was accepted, and the site shows it stored."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>logic.client-only.choice</code> <span class="badge sev-low">low</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/602.html">CWE-602</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/20.html">CWE-20</a></p>

## What it means

The page offers a list to choose from, or the API's description names the values a field takes, but the server takes any: one that isn't among them was accepted, and the site shows it stored. Code that expects one of the offered values may do something else with another, and a choice hidden from a user (a plan, a status) can be made anyway.

## How to fix it

Compare the value with the choices this user is offered, on the server, and refuse any other. Use an enumerated type or a foreign key where one fits.

## How yawast finds it

The [`logic.client-limits`](/checks/#logic.client-limits) check (Limits only the client has): Sends forms, and JSON requests with an API description, with values just past the limits the page or the description sets (a range, a price, a choice, a read-only value, a format, a length), and reports those the server stored or used, shown by the site afterwards. An edited record is put back; at most 100 submissions in a scan. It runs at the intrusive level.

## References

- [OWASP ASVS 5.0 - V2.2 Input Validation](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md)
- [CWE-602 - Client-Side Enforcement of Server-Side Security](https://cwe.mitre.org/data/definitions/602.html)
- [OWASP Input Validation Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)
- [CWE-602](https://cwe.mitre.org/data/definitions/602.html)
- [CWE-20](https://cwe.mitre.org/data/definitions/20.html)

## Related findings

- [Negative Number Accepted Past the Client's Limit](/rules/logic.client-only.negative/) (`logic.client-only.negative`)
- [Price Taken From the Client](/rules/logic.client-only.price/) (`logic.client-only.price`)
- [Range Checked Only by the Client](/rules/logic.client-only.range/) (`logic.client-only.range`)
- [Read-Only Field Changed](/rules/logic.client-only.read-only/) (`logic.client-only.read-only`)
- [Text Format or Length Checked Only by the Client](/rules/logic.client-only.text/) (`logic.client-only.text`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
