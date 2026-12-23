"""What generate.py adds to the CWE lists in sources.json: rules the
lists' CWEs miss (or that have no CWE), by family, and requirements a scan
can't test. A rule may sit under more than one category.

Edit this, then run generate.py.
"""

# The OWASP Top 10, both editions: (rule patterns, the 2025 category, the
# 2021 category). Patterns are rule IDs or path.Match patterns.
TOP10_FAMILIES = [
    # Transport and cryptography: TLS, SSH, mail transport.
    (["tls.*", "ssh.cipher.*", "ssh.kex.*", "ssh.mac.*", "ssh.hostkey*", "ssh.protocol.*", "ssh.sshfp.*", "ssh.terrapin", "mail.no-transport-security", "mail.mta-sts.*",
      "mail.dane.*", "mail.tls-rpt.*", "mail.smtp.starttls*", "mail.client.tls*", "http.https.*", "http.hsts.*"],
     "A04", "A02"),
    # Configuration: headers and cookies (also in A06:2025 / A04:2021 by
    # their CWE, 693, where OWASP puts them), DNS and mail records, default
    # and sample content, risky methods, files left on the server.
    (["http.headers.*", "http.csp.*", "http.cookies.*", "mail.spf.*", "mail.dkim.*", "mail.dmarc.*", "mail.bimi.*",
      "mail.mx.*", "dns.*", "http.security-txt.*", "http.methods.*", "http.content.default-page", "app.*.sample",
      "app.*.examples", "http.files.*", "http.clock-skew", "auth.use-notification.*",
      "app.admin-panel", "app.debug-mode", "http.debug.*", "app.tomcat.manager", "app.tomcat.host-manager", "mail.smtp.*",
      "http.api.old-version", "http.api.spec-security-mismatch"],
     "A02", "A05"),
    # Injection the lists' CWEs miss.
    (["inject.prototype-pollution.*", "inject.csv", "inject.format-string", "inject.nosqli", "inject.redos"], "A05", "A03"),
    # Instructions to the model in an MCP server's tool descriptions: prompt
    # injection, which OWASP files under injection.
    (["http.mcp.tool-poisoning"], "A05", "A03"),
    # Headers a gateway routes by that the server doesn't check against the
    # body: request parsing, as smuggling is (A06:2025 by CWE-436).
    (["http.mcp.header-mismatch"], None, "A05"),
    # Methods a gateway maps that weren't meant for it: configuration.
    (["http.grpc.gateway-exposed"], None, "A05"),
    # Authentication.
    (["auth.user-enum.*", "auth.initial-password.*", "ssh.auth.*", "auth.email-factor", "auth.mfa.*",
      "app.tomcat.manager-password", "http.content.password-shown"], "A07", "A07"),
    # Access control: cross-site WebSocket hijacking, pages served before a
    # redirect away from them.
    (["http.websocket.origin-not-checked", "http.redirect.page", "http.jsonp.callback"], "A01", "A01"),
    # Resources without limits.
    (["http.grpc.message-size-raised", "http.grpc.decompression-unlimited",
      "http.upload.decompression-bomb", "http.upload.pixel-flood", "http.upload.size-unlimited", "http.graphql.no-depth-limit",
      "http.cookies.too-large", "tls.renegotiation.client", "inject.redos"], "A06", "A04"),
    # Known vulnerabilities in the site's software: also its components'
    # category, beside the weakness's own.
    (["*cve-*", "js.vulnerable.*", "software.outdated", "software.unsupported", "tls.heartbleed", "tls.ticketbleed",
      "tls.robot", "tls.ccs-injection", "app.log4j*", "app.telerik*", "app.struts*", "app.php-fpm*", "app.bash.shellshock",
      "ssh.openssh.*", "ssh.dropbear.*"],
     "A03", "A06"),
]

# The CWE Top 25: rules beyond those with the entry's own CWE, and entries a
# scan can't test (with why).
TOP25_RULES = {
    # Command injection in general (78 is the OS command kind).
    "CWE-77": ["inject.cmdi*"],
}
# Notes for entries tested only in part.
TOP25_NOTES = {
    "CWE-787": "Known vulnerabilities only: memory safety in the server's own code isn't otherwise observable from outside",
    "CWE-416": "Known vulnerabilities only: memory safety in the server's own code isn't otherwise observable from outside",
    "CWE-125": "Known vulnerabilities only: memory safety in the server's own code isn't otherwise observable from outside",
}
TOP25_UNTESTABLE = {
    "CWE-120": "memory safety in the server's own code: seen from outside only as known vulnerabilities, which yawast reports under their own CWEs",
    "CWE-121": "memory safety in the server's own code: seen from outside only as known vulnerabilities, which yawast reports under their own CWEs",
    "CWE-122": "memory safety in the server's own code: seen from outside only as known vulnerabilities, which yawast reports under their own CWEs",
    "CWE-476": "memory safety in the server's own code: seen from outside only as known vulnerabilities, which yawast reports under their own CWEs",
}

# The OWASP API Security Top 10 (2023): each category's rules, by meaning
# (the CWEs OWASP cites are few and general); None for one a scan can't
# test, with why.
API = {
    "API1": (["auth.access.idor"], "objects of one account reached by another (a second account, or IDs in requests)"),
    "API2": (["auth.api.*", "auth.lockout.*", "auth.session.*", "auth.totp.*", "auth.mfa.*", "auth.email-code.*", "auth.default-credentials",
              "auth.password-reset.*", "auth.oauth.*", "auth.saml.*", "auth.user-enum.*", "http.jwt.*", "auth.password.*",
              "http.mcp.unauthenticated*", "http.mcp.fake-token-accepted", "http.mcp.session-*", "http.mcp.auth-metadata-*",
              "http.grpc.unauthenticated*", "http.grpc.fake-token-accepted", "http.grpc.gateway-auth-bypass",
              "http.jsonrpc.unauthenticated*", "http.jsonrpc.fake-token-accepted", "http.jsonrpc.privileged-exposed", "http.jsonrpc.batch-unlimited",
              "tls.client-cert.untrusted-accepted"],
             "sign-in, sessions, tokens, second factors, resets, and their limits, MCP servers' too"),
    "API3": (["auth.mass-assignment.*", "http.content.secret-field", "http.api.undocumented-field", "auth.password-returned"],
             "properties written that shouldn't be (mass assignment), and ones returned that shouldn't be"),
    "API4": (["http.grpc.message-size-raised", "http.grpc.decompression-unlimited", "auth.password-reset.no-rate-limit", "http.graphql.batching", "http.graphql.no-depth-limit",
              "http.upload.decompression-bomb", "inject.redos", "http.cookies.too-large"],
             "requests and inputs without limits"),
    "API5": (["auth.access.unauthenticated", "auth.api.unauthenticated", "auth.mass-assignment.privilege", "http.forbidden.bypass",
              "http.methods.*"],
             "functions reached without the session, past a 403, or by method"),
    "API6": (["auth.lockout.race", "auth.lockout.header-bypass", "auth.password-reset.no-rate-limit",
              "auth.password-reset.token-race", "auth.totp.code-race", "auth.totp.recovery-race", "auth.email-code.no-limit",
              "auth.mfa.limit-bypass"],
             "sign-in, reset, and second-factor flows used in bursts or without limit; the site's own business flows need its rules"),
    "API7": (["inject.ssrf*", "http.open-proxy", "http.host-header.routing", "app.apache.cve-2021-40438"], "server-side request forgery"),
    "API8": (["http.headers.*", "http.cors.*", "http.https.*", "http.errors.*", "http.debug.*", "http.methods.*",
              "http.smuggling*", "app.debug-mode", "tls.protocol.*", "tls.cipher.*", "http.mcp.origin-not-validated",
              "http.mcp.header-mismatch", "http.mcp.secret-in-header", "http.grpc.plaintext", "http.grpc.web-cors",
              "http.grpc.error-details", "http.grpc.admin-exposed", "http.grpc.gateway-exposed",
              "http.jsonrpc.error-details", "http.jsonrpc.cors"],
             "headers, CORS, transport, errors, debug output, methods, and request parsing"),
    "API9": (["http.api.old-version*", "http.api.spec-security-mismatch", "http.graphql.introspection", "http.graphql.ide",
              "http.graphql.suggestions", "http.debug.*", "app.debug-mode", "app.aspnet.debug", "http.grpc.reflection", "http.jsonrpc.discovery-exposed"],
             "older API versions still served, descriptions that disagree with the API, and schemas, consoles, and debug endpoints left reachable"),
    "API10": (None, "how the API treats what it gets from the third-party APIs it calls isn't observable from outside"),
}
