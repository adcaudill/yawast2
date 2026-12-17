---
layout: doc
title: "SAML Response Signature Not Verified"
permalink: /rules/auth.saml.signature-not-verified/
section: reference
rule: auth.saml.signature-not-verified
description: "The service provider signed in with a SAML response whose signature had been removed and whose NameID had been changed to an identity no one has."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.saml.signature-not-verified</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/347.html">CWE-347</a></p>

## What it means

The service provider signed in with a SAML response whose signature had been removed and whose NameID had been changed to an identity no one has. It doesn't verify the signature on the responses it gets (or verifies one only when it's there), so anyone can sign in as any user by writing an assertion of their own.

## How to fix it

Require every assertion (or the response that holds it) to be signed by the identity provider's key, configured at the service provider; refuse a response with no valid signature. Use a maintained SAML library in strict mode.

## How yawast finds it

The [`auth.saml`](/checks/#auth.saml) check (SAML sign-in): Signs in through the identity provider with the scan's account, holds the SAML response the browser posts to the service provider, and sends forgeries of it: the signature removed, the assertion re-signed with a key of yawast's own, a forged assertion wrapped around and beside the signed one, a comment in the signed NameID, and the same response twice. Needs an account that signs in through the identity provider. It runs at the intrusive level.

## References

- [OWASP SAML Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html)
- [CWE-347](https://cwe.mitre.org/data/definitions/347.html)

## Related findings

- [SAML NameID Read Only Up to a Comment](/rules/auth.saml.comment-truncation/) (`auth.saml.comment-truncation`)
- [SAML Response Accepted Twice](/rules/auth.saml.replay/) (`auth.saml.replay`)
- [SAML Signature Wrapping](/rules/auth.saml.signature-wrapping/) (`auth.saml.signature-wrapping`)
- [SAML Response Signature Checked Against the Key It Carries](/rules/auth.saml.untrusted-key/) (`auth.saml.untrusted-key`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
