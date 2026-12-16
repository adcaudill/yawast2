---
layout: doc
title: "Session Survives Inactivity"
permalink: /rules/auth.session.idle-timeout/
section: reference
rule: auth.session.idle-timeout
description: "A session the scan signed in and then left unused for the idle period (--idle-timeout, 15 minutes by default) still worked: the application doesn't end sessions after inactivity."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.session.idle-timeout</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/613.html">CWE-613</a></p>

## What it means

A session the scan signed in and then left unused for the idle period (--idle-timeout, 15 minutes by default) still worked: the application doesn't end sessions after inactivity. An unattended browser, or a copy of the session cookie, keeps the account open indefinitely. Federal systems (NIST SP 800-53 AC-12 and SC-10) and OWASP ASVS (V7.3.1) require an inactivity timeout. Found by the opt-in auth.idle-timeout check.

## How to fix it

End sessions on the server after a period of inactivity suited to the application's risk (15 minutes is common for sensitive systems), and require signing in again.

## How yawast finds it

The [`auth.idle-timeout`](/checks/#auth.idle-timeout) check (Session idle timeout): Signs in with a session of its own, leaves it unused for --idle-timeout (15 minutes by default), and reports it if it still works. Opt-in: the scan takes at least that long. It runs at the safe level, off by default (run it with `--enable auth.idle-timeout`).

## References

- [CWE-613](https://cwe.mitre.org/data/definitions/613.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
