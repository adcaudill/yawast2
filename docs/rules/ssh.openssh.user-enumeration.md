---
layout: doc
title: "OpenSSH User Enumeration (CVE-2018-15473)"
permalink: /rules/ssh.openssh.user-enumeration/
section: reference
rule: ssh.openssh.user-enumeration
description: "The server's OpenSSH version (before 7.8) answers malformed authentication requests differently for users that exist (CVE-2018-15473; and before 7.3, password checks take longer for them, CVE-2016-6210), so anyone can learn its account names, the first step of guessing their passwords."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>ssh.openssh.user-enumeration</code> <span class="badge sev-medium">medium</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/204.html">CWE-204</a></p>

## What it means

The server's OpenSSH version (before 7.8) answers malformed authentication requests differently for users that exist (CVE-2018-15473; and before 7.3, password checks take longer for them, CVE-2016-6210), so anyone can learn its account names, the first step of guessing their passwords. Found by version: a distribution's build may carry the fix.

## How to fix it

Update OpenSSH to 7.8 or later.

## How yawast finds it

The [`ssh.vulnerabilities`](/checks/#ssh.vulnerabilities) check (SSH server vulnerabilities by version): Reports known vulnerabilities of the server's version: OpenSSH (CVE-2024-6387, CVE-2023-25136, CVE-2025-26466, user enumeration), libssh (CVE-2018-10933), Erlang/OTP (CVE-2025-32433), and Dropbear. It runs at the passive level.

## References

- [CVE-2018-15473](https://nvd.nist.gov/vuln/detail/CVE-2018-15473)
- [CWE-204](https://cwe.mitre.org/data/definitions/204.html)

## Related findings

- [Dropbear Before 2016.74 (CVE-2016-7406)](/rules/ssh.dropbear.cve-2016-7406/) (`ssh.dropbear.cve-2016-7406`)
- [Erlang/OTP SSH Pre-Authentication Code Execution (CVE-2025-32433)](/rules/ssh.erlang.cve-2025-32433/) (`ssh.erlang.cve-2025-32433`)
- [libssh Server Authentication Bypass (CVE-2018-10933)](/rules/ssh.libssh.cve-2018-10933/) (`ssh.libssh.cve-2018-10933`)
- [OpenSSH 9.1p1 Pre-Authentication Double Free (CVE-2023-25136)](/rules/ssh.openssh.cve-2023-25136/) (`ssh.openssh.cve-2023-25136`)
- [OpenSSH regreSSHion (CVE-2024-6387)](/rules/ssh.openssh.cve-2024-6387/) (`ssh.openssh.cve-2024-6387`)
- [OpenSSH Pre-Authentication Resource Exhaustion (CVE-2025-26466)](/rules/ssh.openssh.cve-2025-26466/) (`ssh.openssh.cve-2025-26466`)
- [OpenSSH Password Bypass on musl (sshole, CVE-2026-123158)](/rules/ssh.openssh.cve-2026-123158/) (`ssh.openssh.cve-2026-123158`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
