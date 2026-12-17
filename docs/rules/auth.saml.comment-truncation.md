---
layout: doc
title: "SAML NameID Read Only Up to a Comment"
permalink: /rules/auth.saml.comment-truncation/
section: reference
rule: auth.saml.comment-truncation
description: "With an XML comment added inside the signed NameID (which leaves the signature valid: canonicalization drops comments), the service provider signed in as the NameID cut at the comment."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.saml.comment-truncation</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/436.html">CWE-436</a></p>

## What it means

With an XML comment added inside the signed NameID (which leaves the signature valid: canonicalization drops comments), the service provider signed in as the NameID cut at the comment. Someone who can have the identity provider assert a NameID like admin@example.com.attacker.example (by registering it) can add a comment and sign in as admin@example.com.

## How to fix it

Read the NameID's whole text (every text node, not the first); update the SAML library (CVE-2017-11427 and its family).

## How yawast finds it

The [`auth.saml`](/checks/#auth.saml) check (SAML sign-in): Signs in through the identity provider with the scan's account, holds the SAML response the browser posts to the service provider, and sends forgeries of it: the signature removed, the assertion re-signed with a key of yawast's own, a forged assertion wrapped around and beside the signed one, a comment in the signed NameID, and the same response twice. Needs an account that signs in through the identity provider. It runs at the intrusive level.

## References

- [Duo - Duo Finds SAML Vulnerabilities Affecting Multiple Implementations](https://duo.com/blog/duo-finds-saml-vulnerabilities-affecting-multiple-implementations)
- [CVE-2017-11427](https://nvd.nist.gov/vuln/detail/CVE-2017-11427)
- [CWE-436](https://cwe.mitre.org/data/definitions/436.html)

## Related findings

- [SAML Response Accepted Twice](/rules/auth.saml.replay/) (`auth.saml.replay`)
- [SAML Response Signature Not Verified](/rules/auth.saml.signature-not-verified/) (`auth.saml.signature-not-verified`)
- [SAML Signature Wrapping](/rules/auth.saml.signature-wrapping/) (`auth.saml.signature-wrapping`)
- [SAML Response Signature Checked Against the Key It Carries](/rules/auth.saml.untrusted-key/) (`auth.saml.untrusted-key`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
