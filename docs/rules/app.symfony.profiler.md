---
layout: doc
title: "Symfony Profiler Exposed"
permalink: /rules/app.symfony.profiler/
section: reference
rule: app.symfony.profiler
description: "The Symfony web profiler is reachable: the application runs in the dev environment."
---
<!-- Generated from the rule catalog by scripts/update-site-data.sh; edit internal/rules/catalog instead. -->
{% raw %}
<p class="rule-meta"><code>app.symfony.profiler</code> <span class="badge sev-high">high</span> <a class="badge" href="https://cwe.mitre.org/data/definitions/489.html">CWE-489</a> <a class="badge" href="https://cwe.mitre.org/data/definitions/200.html">CWE-200</a></p>

## What it means

The Symfony web profiler is reachable: the application runs in the dev environment. The profiler records every request, with its headers, cookies, session, and parameters, and shows the application's configuration, which includes secrets.

## How to fix it

Run the application with APP_ENV=prod and APP_DEBUG=0, and do not install symfony/web-profiler-bundle in production.

## How yawast finds it

The [`discovery.files`](/checks/#discovery.files) check (Sensitive files): Requests well-known sensitive paths (phpinfo, .git, .env, server-status, ...) and confirms each by its content, accounting for soft-404 responses. It runs at the safe level.

The [`http.debug`](/checks/#http.debug) check (Debug output and tools): Finds debug logs in response headers (ChromeLogger, FirePHP), and debug toolbars and profilers (Symfony, Clockwork, PHP DebugBar, MiniProfiler, Django Debug Toolbar), and checks whether the request data they store can be read. It runs at the safe level.

## References

- [Symfony - Profiler](https://symfony.com/doc/current/profiler.html)
- [CWE-489](https://cwe.mitre.org/data/definitions/489.html)
- [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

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
- [Tomcat Examples Application Deployed](/rules/app.tomcat.examples/) (`app.tomcat.examples`)
- [Tomcat Host Manager Exposed](/rules/app.tomcat.host-manager/) (`app.tomcat.host-manager`)
- [Tomcat Manager Exposed](/rules/app.tomcat.manager/) (`app.tomcat.manager`)
- [Werkzeug Debugger Console Exposed](/rules/app.werkzeug.console/) (`app.werkzeug.console`)
- [Debug Tool's Request Records Readable](/rules/http.debug.data-readable/) (`http.debug.data-readable`)
- [Debug Log Sent in Response Headers](/rules/http.debug.log-headers/) (`http.debug.log-headers`)
- [Debug Toolbar or Profiler Active](/rules/http.debug.toolbar/) (`http.debug.toolbar`)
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
- [Git Repository Exposed](/rules/http.files.git/) (`http.files.git`)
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
