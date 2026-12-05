---
layout: doc
title: "BIMI Published Without an Enforcing DMARC Policy"
permalink: /rules/mail.bimi.dmarc-not-enforcing/
section: reference
rule: mail.bimi.dmarc-not-enforcing
description: "BIMI logos are shown only for domains whose DMARC policy is quarantine or reject for all mail (pct=100); with the current policy, clients ignore the BIMI record."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>mail.bimi.dmarc-not-enforcing</code> <span class="badge sev-info">info</span></p>

## What it means

BIMI logos are shown only for domains whose DMARC policy is quarantine or reject for all mail (pct=100); with the current policy, clients ignore the BIMI record.

## How to fix it

Move DMARC to p=quarantine or p=reject with pct=100.

## How yawast finds it

The [`mail.bimi`](/checks/#mail.bimi) check (BIMI record): Records the mail domain's BIMI record, and reports one that is invalid or ignored for want of an enforcing DMARC policy. It runs at the passive level.

## Related findings

- [BIMI Record Is Invalid](/rules/mail.bimi.invalid/) (`mail.bimi.invalid`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
