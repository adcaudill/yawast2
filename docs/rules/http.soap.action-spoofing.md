---
layout: doc
title: "SOAP Action Spoofing"
permalink: /rules/http.soap.action-spoofing/
section: reference
rule: http.soap.action-spoofing
description: "A SOAP endpoint runs a request whose action (the SOAPAction header, or SOAP 1.2's action parameter) names a different operation from the one its body invokes: given one operation's body with another's action, it answered with one of them rather than a fault."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.soap.action-spoofing</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/436.html">CWE-436</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/285.html">CWE-285</a></p>

## What it means

A SOAP endpoint runs a request whose action (the SOAPAction header, or SOAP 1.2's action parameter) names a different operation from the one its body invokes: given one operation's body with another's action, it answered with one of them rather than a fault. Where a gateway, web application firewall, or the server's own authorization decides by the action while the operation dispatched is the body's (or the other way around), anyone can name an operation they're allowed and run one they aren't. The evidence says which one ran. Only operations whose names say they read were used.

## How to fix it

Have the server refuse requests whose action doesn't match the body's operation (a SOAP fault), and make every access decision on the operation that is dispatched, never on the SOAPAction header alone.

## How yawast finds it

The [`http.soap-action`](/checks/#http.soap-action) check (SOAP action spoofing): Sends a read-only SOAP operation's body with another read-only operation's action, and reports a server that runs either rather than refusing the mismatch. It runs at the safe level.

## References

- [ZAP - SOAP Action Spoofing (90026)](https://www.zaproxy.org/docs/alerts/90026/)
- [WS-Attacks - SOAPAction spoofing](https://www.ws-attacks.org/SOAPAction_Spoofing)
- [CWE-436](https://cwe.mitre.org/data/definitions/436.html)
- [CWE-285](https://cwe.mitre.org/data/definitions/285.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
