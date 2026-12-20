---
layout: doc
title: "Git Repository Exposed"
permalink: /rules/http.files.git/
section: reference
rule: http.files.git
description: "Git metadata is served from the web root."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>http.files.git</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/538.html">CWE-538</a></p>

## What it means

Git metadata is served from the web root. Attackers can often reconstruct the full source code and history, including any committed secrets.

## Impact

An attacker can download the repository: the application's full source code and history, which often includes credentials, API keys, and internal details committed at some point, and makes finding other flaws much easier.

## How it works

The site serves its `.git` directory, usually because the site was deployed
with `git clone` or `git pull` into the web root. Tools can rebuild the whole
repository from these files, even without directory listings.

## How to fix it

Deploy build artifacts rather than a checkout, or keep `.git` outside the web
root. Block dotfiles at the web server as a safety net:

```nginx
location ~ /\.(?!well-known) { deny all; }
```

Then assume everything in the repository's history is public: rotate any
credentials that were ever committed.

## How yawast finds it

The [`discovery.files`](/checks/#discovery.files) check (Sensitive files): Requests well-known sensitive paths (phpinfo, .git, .env, server-status, ...) and confirms each by its content, accounting for soft-404 responses. It runs at the safe level.

## References

- [CWE-538](https://cwe.mitre.org/data/definitions/538.html)

## Related findings

- [Administration Console Exposed](/rules/app.admin-panel/) (`app.admin-panel`)
- [Jenkins Script Console Open](/rules/app.jenkins.script-console/) (`app.jenkins.script-console`)
- [Jira Detected](/rules/app.jira.detected/) (`app.jira.detected`)
- [Jira Public Sign-up Enabled](/rules/app.jira.signup/) (`app.jira.signup`)
- [Laravel Ignition Can Execute Commands](/rules/app.laravel.ignition/) (`app.laravel.ignition`)
- [Rails Development Info Pages](/rules/app.rails.info/) (`app.rails.info`)
- [Solr Admin API Open](/rules/app.solr.admin-unauthenticated/) (`app.solr.admin-unauthenticated`)
- [Spring Boot Actuator Endpoints Exposed](/rules/app.spring.actuator/) (`app.spring.actuator`)
- [Apache Struts Sample Application](/rules/app.struts.sample/) (`app.struts.sample`)
- [Symfony Profiler Exposed](/rules/app.symfony.profiler/) (`app.symfony.profiler`)
- [Tomcat Examples Application Deployed](/rules/app.tomcat.examples/) (`app.tomcat.examples`)
- [Tomcat Host Manager Exposed](/rules/app.tomcat.host-manager/) (`app.tomcat.host-manager`)
- [Tomcat Manager Exposed](/rules/app.tomcat.manager/) (`app.tomcat.manager`)
- [Werkzeug Debugger Console Exposed](/rules/app.werkzeug.console/) (`app.werkzeug.console`)
- [Server Version on Error Pages](/rules/http.errors.version-disclosure/) (`http.errors.version-disclosure`)
- [API Description Published](/rules/http.files.api-description/) (`http.files.api-description`)
- [ASP.NET Trace Viewer Exposed](/rules/http.files.aspnet-trace/) (`http.files.aspnet-trace`)
- [Bazaar Repository Exposed](/rules/http.files.bzr/) (`http.files.bzr`)
- [CGI Environment Script Exposed](/rules/http.files.cgi-env/) (`http.files.cgi-env`)
- [Configuration File Exposed](/rules/http.files.config/) (`http.files.config`)
- [Credentials or Private Key Exposed](/rules/http.files.credentials/) (`http.files.credentials`)
- [Permissive Cross-Domain Policy](/rules/http.files.crossdomain-permissive/) (`http.files.crossdomain-permissive`)
- [CVS Metadata Exposed](/rules/http.files.cvs/) (`http.files.cvs`)
- [ELMAH Error Log Exposed](/rules/http.files.elmah/) (`http.files.elmah`)
- [Environment File Exposed](/rules/http.files.env/) (`http.files.env`)
- [Mercurial Repository Exposed](/rules/http.files.hg/) (`http.files.hg`)
- [IDE Project Files Exposed](/rules/http.files.ide-config/) (`http.files.ide-config`)
- [JBoss Status Servlet Exposed (CVE-2010-1428)](/rules/http.files.jboss-status/) (`http.files.jboss-status`)
- [Monitoring Metrics Exposed](/rules/http.files.metrics/) (`http.files.metrics`)
- [nginx Status Page Exposed](/rules/http.files.nginx-status/) (`http.files.nginx-status`)
- [phpinfo() Page Exposed](/rules/http.files.phpinfo/) (`http.files.phpinfo`)
- [Server Status Page Exposed](/rules/http.files.server-status/) (`http.files.server-status`)
- [Subversion Metadata Exposed](/rules/http.files.svn/) (`http.files.svn`)
- [Terraform State File Exposed](/rules/http.files.terraform-state/) (`http.files.terraform-state`)
- [Version-Revealing File Exposed](/rules/http.files.version-file/) (`http.files.version-file`)
- [WEB-INF Directory Readable](/rules/http.files.web-inf/) (`http.files.web-inf`)
- [WS_FTP Log Exposed](/rules/http.files.ws-ftp-log/) (`http.files.ws-ftp-log`)

[All rules](/rules/) · [Suppressing a finding](/ci/#accepting-findings-ignore-rules)
{% endraw %}
