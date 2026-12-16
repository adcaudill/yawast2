---
layout: doc
title: "Server Clock Out of Step"
permalink: /rules/http.clock-skew/
section: reference
rule: http.clock-skew
description: "The server's responses carry a Date minutes away from the scanning machine's clock, consistently: the server's clock isn't kept synchronized (NTP keeps clocks within milliseconds)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.clock-skew</code> <span class="badge sev-low">low</span></p>

## What it means

The server's responses carry a Date minutes away from the scanning machine's clock, consistently: the server's clock isn't kept synchronized (NTP keeps clocks within milliseconds). Clocks out of step break the correlation of logs across systems, and checks that depend on time: token and certificate validity, and time-based one-time codes. The scanning machine's clock is assumed to be right; check it if this appears for every site.

## How to fix it

Synchronize the server's clock with a reliable time source (NTP or chrony), and monitor it.

## How yawast finds it

The [`http.clock`](/checks/#http.clock) check (Server clock): Compares the Date header of a few responses with the scanning machine's clock. It runs at the safe level.

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
