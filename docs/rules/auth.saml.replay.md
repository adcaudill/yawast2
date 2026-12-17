---
layout: doc
title: "SAML Response Accepted Twice"
permalink: /rules/auth.saml.replay/
section: reference
rule: auth.saml.replay
description: "The same SAML response signed in twice."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.saml.replay</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/294.html">CWE-294</a></p>

## What it means

The same SAML response signed in twice. The service provider keeps no record of the assertions it has taken, so a response that leaks (in browser history, a proxy or server log) signs in as its user again, until it expires.

## How to fix it

Record each assertion's ID until its NotOnOrAfter, and refuse one seen before; check InResponseTo against the requests the service provider sent.

## How yawast finds it

The [`auth.saml`](/checks/#auth.saml) check (SAML sign-in): Signs in through the identity provider with the scan's account, holds the SAML response the browser posts to the service provider, and sends forgeries of it: the signature removed, the assertion re-signed with a key of yawast's own, a forged assertion wrapped around and beside the signed one, a comment in the signed NameID, and the same response twice. Needs an account that signs in through the identity provider. It runs at the intrusive level.

## References

- [OWASP SAML Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html)
- [CWE-294](https://cwe.mitre.org/data/definitions/294.html)

## Related findings

- [SAML NameID Read Only Up to a Comment](/rules/auth.saml.comment-truncation/) (`auth.saml.comment-truncation`)
- [SAML Response Signature Not Verified](/rules/auth.saml.signature-not-verified/) (`auth.saml.signature-not-verified`)
- [SAML Signature Wrapping](/rules/auth.saml.signature-wrapping/) (`auth.saml.signature-wrapping`)
- [SAML Response Signature Checked Against the Key It Carries](/rules/auth.saml.untrusted-key/) (`auth.saml.untrusted-key`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
