---
layout: doc
title: "SAML Response Signature Checked Against the Key It Carries"
permalink: /rules/auth.saml.untrusted-key/
section: reference
rule: auth.saml.untrusted-key
description: "The service provider signed in with a SAML response re-signed with a key yawast made up, its certificate in the signature's KeyInfo, and the NameID changed to an identity no one has."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.saml.untrusted-key</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/347.html">CWE-347</a></p>

## What it means

The service provider signed in with a SAML response re-signed with a key yawast made up, its certificate in the signature's KeyInfo, and the NameID changed to an identity no one has. It checks the signature with the certificate the response carries rather than the identity provider's, so anyone can sign an assertion of their own and sign in as any user.

## How to fix it

Verify signatures only with the identity provider's certificate (or key) from its metadata, configured at the service provider; ignore the certificate in KeyInfo, or require it to match exactly.

## How yawast finds it

The [`auth.saml`](/checks/#auth.saml) check (SAML sign-in): Signs in through the identity provider with the scan's account, holds the SAML response the browser posts to the service provider, and sends forgeries of it: the signature removed, the assertion re-signed with a key of yawast's own, a forged assertion wrapped around and beside the signed one, a comment in the signed NameID, and the same response twice. Needs an account that signs in through the identity provider. It runs at the intrusive level.

## References

- [OWASP SAML Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html)
- [CWE-347](https://cwe.mitre.org/data/definitions/347.html)

## Related findings

- [SAML NameID Read Only Up to a Comment](/rules/auth.saml.comment-truncation/) (`auth.saml.comment-truncation`)
- [SAML Response Accepted Twice](/rules/auth.saml.replay/) (`auth.saml.replay`)
- [SAML Response Signature Not Verified](/rules/auth.saml.signature-not-verified/) (`auth.saml.signature-not-verified`)
- [SAML Signature Wrapping](/rules/auth.saml.signature-wrapping/) (`auth.saml.signature-wrapping`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
