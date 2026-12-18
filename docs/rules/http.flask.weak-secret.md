---
layout: doc
title: "Flask Session Signed With a Known Secret Key"
permalink: /rules/http.flask.weak-secret/
section: reference
rule: http.flask.weak-secret
description: "The site's Flask session cookie is signed with a secret key known to be used: a framework or project default, or one printed in documentation or a tutorial (the evidence names which)."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.flask.weak-secret</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/321.html">CWE-321</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/798.html">CWE-798</a></p>

## What it means

The site's Flask session cookie is signed with a secret key known to be used: a framework or project default, or one printed in documentation or a tutorial (the evidence names which). Whoever knows the key can sign a session of their own, with any contents the application trusts there (who is signed in, their roles, a cart), and the site accepts it. yawast verified the cookie's signature offline; it sent no forged session.

## How to fix it

Set SECRET_KEY to a long random value kept out of source control (for example, secrets.token_hex(32), from the environment or a secrets store), and rotate it: changing it signs out every session.

## How yawast finds it

The [`http.flask-session`](/checks/#http.flask-session) check (Flask session signed with a known key (CVE-2023-27524, CVE-2020-17526)): Checks the Flask session cookies the site sets against secret keys known to be used (Apache Superset's defaults and documented examples, Apache Airflow's default, Flask's tutorials, placeholders), by their signature: nothing is sent. On Superset and Airflow, asks for a page that sets a session when none was collected. It runs at the safe level.

## References

- [Flask - SECRET_KEY](https://flask.palletsprojects.com/en/stable/config/#SECRET_KEY)
- [Flask-Unsign](https://github.com/Paradoxis/Flask-Unsign)
- [CWE-321](https://cwe.mitre.org/data/definitions/321.html)
- [CWE-798](https://cwe.mitre.org/data/definitions/798.html)

## Related findings

- [Apache Airflow Default Secret Key (CVE-2020-17526)](/rules/app.airflow.cve-2020-17526/) (`app.airflow.cve-2020-17526`)
- [Apache Superset Session Signed With a Known Secret Key (CVE-2023-27524)](/rules/app.superset.cve-2023-27524/) (`app.superset.cve-2023-27524`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
