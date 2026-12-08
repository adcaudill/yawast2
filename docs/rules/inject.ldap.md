---
layout: doc
title: "LDAP Injection"
permalink: /rules/inject.ldap/
section: reference
rule: inject.ldap
description: "Input is concatenated into an LDAP search filter without escaping."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>inject.ldap</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/90.html">CWE-90</a></p>

## What it means

Input is concatenated into an LDAP search filter without escaping. Filter syntax in it (parentheses, "*", "\" escapes) changes the search: a sign-in can find an account without its exact name, or a condition the attacker adds, and a search can list entries and read attribute values one character at a time (passwords, where the directory lets the application read them). yawast showed it with requests that only an LDAP filter reads that way: a filter error from a parenthesis, a true and a false condition answered differently, an RFC 4515 escape and a wildcard finding an entry, or a sign-in with the configured account's name partly replaced by a wildcard. The evidence names the technique.

## How to fix it

Escape every value put into a filter (RFC 4515: "\", "*", "(", ")", and NUL as \5c, \2a, \28, \29, \00): PHP's ldap_escape with LDAP_ESCAPE_FILTER, ldap3's escape_filter_chars, go-ldap's EscapeFilter, or a filter template with arguments (JNDI's search(name, filter, args, controls), Spring LDAP's LdapQueryBuilder, ldapjs's filter objects). Escape values put into DNs too (RFC 4514). Sign users in by binding as the entry found for an exact name, and refuse a search that finds more than one.

## How yawast finds it

The [`inject.ldap`](/checks/#inject.ldap) check (LDAP injection): Sends LDAP filter syntax in parameters: a broken filter's error, conditions true and false, and an RFC 4515 escape and a wildcard that only an LDAP filter reads, each against a value that finds an entry. It runs at the safe level.

The [`auth.ldap-login`](/checks/#auth.ldap-login) check (LDAP injection in sign-in): Signs in with the configured account's name partly replaced by an LDAP wildcard and escape: a directory search built from the name unescaped finds the account anyway. Needs --login-user. It runs at the safe level.

## References

- [OWASP LDAP Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html)
- [CWE-90](https://cwe.mitre.org/data/definitions/90.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
