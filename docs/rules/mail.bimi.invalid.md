---
layout: doc
title: "BIMI Record Is Invalid"
permalink: /rules/mail.bimi.invalid/
section: reference
rule: mail.bimi.invalid
description: "The domain's BIMI record (default._bimi) is malformed or uses URLs that are not HTTPS, so mail clients show no logo."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.bimi.invalid</code> <span class="badge sev-low">low</span></p>

## What it means

The domain's BIMI record (default._bimi) is malformed or uses URLs that are not HTTPS, so mail clients show no logo.

## How to fix it

Publish "v=BIMI1; l=https://.../logo.svg; a=https://.../vmc.pem".

## How yawast finds it

The [`mail.bimi`](/checks/#mail.bimi) check (BIMI record): Records the mail domain's BIMI record, and reports one that is invalid or ignored for want of an enforcing DMARC policy. It runs at the passive level.

## Related findings

- [BIMI Published Without an Enforcing DMARC Policy](/rules/mail.bimi.dmarc-not-enforcing/) (`mail.bimi.dmarc-not-enforcing`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
