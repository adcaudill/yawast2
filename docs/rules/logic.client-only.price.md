---
layout: doc
title: "Price Taken From the Client"
permalink: /rules/logic.client-only.price/
section: reference
rule: logic.client-only.price
description: "The page sends a price or an amount back to the server in a hidden or read-only field, and the server uses the one it's sent: a lower one was accepted, and the site shows it."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>logic.client-only.price</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/472.html">CWE-472</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/602.html">CWE-602</a></p>

## What it means

The page sends a price or an amount back to the server in a hidden or read-only field, and the server uses the one it's sent: a lower one was accepted, and the site shows it. A buyer can change it with the browser's developer tools. No order was placed, so what the site would charge in the end wasn't seen.

## How to fix it

Look prices, discounts, and totals up on the server from the item's id when the request arrives, and again when the order is placed. Don't send them back from the page at all.

## How yawast finds it

The [`logic.client-limits`](/checks/#logic.client-limits) check (Limits only the client has): Sends forms, and JSON requests with an API description, with values just past the limits the page or the description sets (a range, a price, a choice, a read-only value, a format, a length), and reports those the server stored or used, shown by the site afterwards. An edited record is put back; at most 100 submissions in a scan. It runs at the intrusive level.

## References

- [OWASP ASVS 5.0 - V2.2 Input Validation](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md)
- [CWE-602 - Client-Side Enforcement of Server-Side Security](https://cwe.mitre.org/data/definitions/602.html)
- [OWASP Input Validation Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)
- [CWE-472](https://cwe.mitre.org/data/definitions/472.html)
- [CWE-602](https://cwe.mitre.org/data/definitions/602.html)

## Related findings

- [Value Accepted That Was Never Offered](/rules/logic.client-only.choice/) (`logic.client-only.choice`)
- [Negative Number Accepted Past the Client's Limit](/rules/logic.client-only.negative/) (`logic.client-only.negative`)
- [Range Checked Only by the Client](/rules/logic.client-only.range/) (`logic.client-only.range`)
- [Read-Only Field Changed](/rules/logic.client-only.read-only/) (`logic.client-only.read-only`)
- [Text Format or Length Checked Only by the Client](/rules/logic.client-only.text/) (`logic.client-only.text`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
