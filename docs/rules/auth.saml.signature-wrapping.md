---
layout: doc
title: "SAML Signature Wrapping"
permalink: /rules/auth.saml.signature-wrapping/
section: reference
rule: auth.saml.signature-wrapping
description: "The service provider signed in as a forged identity from a SAML response holding the identity provider's signed assertion unchanged and a second, unsigned assertion yawast added."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.saml.signature-wrapping</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/347.html">CWE-347</a></p>

## What it means

The service provider signed in as a forged identity from a SAML response holding the identity provider's signed assertion unchanged and a second, unsigned assertion yawast added. It verifies the signature, then reads its user from an assertion other than the one signed (XML signature wrapping), so anyone with one valid response, their own, can sign in as any user.

## How to fix it

Read the user only from the element the signature covers (the one the verifier returns), and refuse a response holding more than one assertion; use a maintained SAML library in strict mode, with schema validation.

## How yawast finds it

The [`auth.saml`](/checks/#auth.saml) check (SAML sign-in): Signs in through the identity provider with the scan's account, holds the SAML response the browser posts to the service provider, and sends forgeries of it: the signature removed, the assertion re-signed with a key of yawast's own, a forged assertion wrapped around and beside the signed one, a comment in the signed NameID, and the same response twice. Needs an account that signs in through the identity provider. It runs at the intrusive level.

## References

- [On Breaking SAML - Be Whoever You Want to Be (USENIX Security 2012)](https://www.usenix.org/conference/usenixsecurity12/technical-sessions/presentation/somorovsky)
- [OWASP SAML Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html)
- [CWE-347](https://cwe.mitre.org/data/definitions/347.html)

## Related findings

- [SAML NameID Read Only Up to a Comment](/rules/auth.saml.comment-truncation/) (`auth.saml.comment-truncation`)
- [SAML Response Accepted Twice](/rules/auth.saml.replay/) (`auth.saml.replay`)
- [SAML Response Signature Not Verified](/rules/auth.saml.signature-not-verified/) (`auth.saml.signature-not-verified`)
- [SAML Response Signature Checked Against the Key It Carries](/rules/auth.saml.untrusted-key/) (`auth.saml.untrusted-key`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
