---
layout: doc
title: "No System Use Notification Before Sign-In"
permalink: /rules/auth.use-notification.missing/
section: reference
rule: auth.use-notification.missing
description: "The sign-in pages show no system use notification: no statement that the system is for authorized use, that use may be monitored and recorded, or that using it means consent to that (NIST SP 800-53 AC-8)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>auth.use-notification.missing</code> <span class="badge sev-low">low</span></p>

## What it means

The sign-in pages show no system use notification: no statement that the system is for authorized use, that use may be monitored and recorded, or that using it means consent to that (NIST SP 800-53 AC-8). Federal information systems, and others held to SP 800-53, must show one before granting access. Reported only with --compliance nist-800-53, and tentative: a notice worded unusually, or shown on a page the scan didn't see, is missed.

## How to fix it

Show the approved system use notification on the sign-in page (or a consent page before it), and have users acknowledge it before signing in.

## How yawast finds it

The [`auth.use-notification`](/checks/#auth.use-notification) check (System use notification): With --compliance nist-800-53, reports sign-in pages without a system use notification (authorized use, consent to monitoring) on them or on the root page. It runs at the passive level.

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
