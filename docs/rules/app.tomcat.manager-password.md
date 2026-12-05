---
layout: doc
title: "Tomcat Manager Default Credentials"
permalink: /rules/app.tomcat.manager-password/
section: reference
rule: app.tomcat.manager-password
description: "The Tomcat Manager or Host Manager accepts a default or documented example username and password."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>app.tomcat.manager-password</code> <span class="badge sev-critical">critical</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/1392.html">CWE-1392</a></p>

## What it means

The Tomcat Manager or Host Manager accepts a default or documented example username and password. Anyone can log in and deploy a WAR file, running code on the server.

## How to fix it

Change the password (or remove the account) in conf/tomcat-users.xml, and restrict the console to trusted addresses.

## How yawast finds it

The [`apps.tomcat.manager-password`](/checks/#apps.tomcat.manager-password) check (Tomcat Manager default credentials): Tries default and example credentials (at most four per username) on Tomcat Manager and Host Manager logins. It runs at the intrusive level.

## References

- [CWE-1392](https://cwe.mitre.org/data/definitions/1392.html)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
