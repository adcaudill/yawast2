---
layout: doc
title: "Text Format or Length Checked Only by the Client"
permalink: /rules/logic.client-only.text/
section: reference
rule: logic.client-only.text
description: "The page, or the API's description, limits a text's length or format, but the server doesn't: a value past the limit was accepted and stored whole."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>logic.client-only.text</code> <span class="badge sev-info">info</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/602.html">CWE-602</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/1284.html">CWE-1284</a></p>

## What it means

The page, or the API's description, limits a text's length or format, but the server doesn't: a value past the limit was accepted and stored whole. By itself this is seldom a weakness, but the limit may be one that other code relies on, and long values cost storage.

## How to fix it

Check lengths and formats on the server with the same limits as the page.

## How yawast finds it

The [`logic.client-limits`](/checks/#logic.client-limits) check (Limits only the client has): Sends forms, and JSON requests with an API description, with values just past the limits the page or the description sets (a range, a price, a choice, a read-only value, a format, a length), and reports those the server stored or used, shown by the site afterwards. An edited record is put back; at most 100 submissions in a scan. It runs at the intrusive level.

## References

- [OWASP ASVS 5.0 - V2.2 Input Validation](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md)
- [CWE-602 - Client-Side Enforcement of Server-Side Security](https://cwe.mitre.org/data/definitions/602.html)
- [OWASP Input Validation Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)
- [CWE-602](https://cwe.mitre.org/data/definitions/602.html)
- [CWE-1284](https://cwe.mitre.org/data/definitions/1284.html)

## Related findings

- [Value Accepted That Was Never Offered](/rules/logic.client-only.choice/) (`logic.client-only.choice`)
- [Negative Number Accepted Past the Client's Limit](/rules/logic.client-only.negative/) (`logic.client-only.negative`)
- [Price Taken From the Client](/rules/logic.client-only.price/) (`logic.client-only.price`)
- [Range Checked Only by the Client](/rules/logic.client-only.range/) (`logic.client-only.range`)
- [Read-Only Field Changed](/rules/logic.client-only.read-only/) (`logic.client-only.read-only`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
