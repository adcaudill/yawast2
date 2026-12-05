/* Terminal demos for the home page. Each scene replays real yawast output
   (shortened, with lab host names replaced); the colors are the ones yawast
   prints in a terminal. */
(function () {
  "use strict";

  var esc = function (s) {
    return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  };
  var span = function (cls, s) { return '<span class="' + cls + '">' + esc(s) + "</span>"; };

  // A finding header, as yawast prints it: [SEV] Title (rule.id)
  var finding = function (sev, title, rule) {
    return span("sev sev-" + sev.toLowerCase(), "[" + sev + "]") + " " + span("t-head", title) + " " + span("t-dim", "(" + rule + ")");
  };
  var field = function (label, value) {
    var pad = (label + ":" + "           ").slice(0, 11);
    return "    " + span("t-dim", pad) + esc(value);
  };
  var obs = function (kind, value) {
    return "  " + span("t-dim", (kind + "                    ").slice(0, 20)) + " " + esc(value);
  };
  var comment = function (s) { return span("t-comment", s); };
  var bold = function (s) { return span("t-head", s); };

  var scenes = {
    scan: [
      { cmd: "yawast scan https://staging.example.com" },
      { wait: 1400 },
      { out: [
        bold("yawast") + " 0.14.0 - https://staging.example.com/",
        "",
        finding("CRITICAL", "Rails File Content Disclosure (CVE-2019-5418)", "app.rails.cve-2019-5418"),
        field("at", "GET https://staging.example.com/board"),
        field("evidence", "root:x:0:0:root:/root:/bin/bash"),
        "",
        finding("HIGH", "SQL Injection", "inject.sqli"),
        field("at", "GET https://staging.example.com/user?name=alice"),
        field("parameter", "name (query)"),
        field("payload", "\"' AND '2228'='2228  /  ' AND '2228'='2277\""),
        field("details", "context=string; technique=boolean-based"),
        "",
        finding("HIGH", "Git Repository Exposed", "http.files.git"),
        field("at", "GET https://staging.example.com/.git/config"),
        field("evidence", "[core]"),
        "",
        finding("HIGH", "CORS Reflects Arbitrary Origins with Credentials", "http.cors.origin-reflected"),
        field("at", "GET https://staging.example.com/api/profile"),
        field("details", "credentials=true; origin=https://ywuawhu2bd.example.net"),
        "",
        finding("MEDIUM", "Reflected Cross-Site Scripting", "inject.xss.reflected"),
        field("at", "GET https://staging.example.com/greet?name=guest"),
        field("parameter", "name (query)"),
        field("evidence", "<ywnnfnddsg>"),
        "",
        finding("MEDIUM", "WordPress Users Listed by the REST API", "app.wordpress.user-enum"),
        field("at", "GET https://staging.example.com/blog/wp-json/wp/v2/users"),
        field("details", "count=2; users=1:admin (admin), 3:jane (Jane Writer)"),
        "",
        finding("LOW", "Cookie Missing HttpOnly Flag", "http.cookies.httponly.missing"),
        field("at", "GET https://staging.example.com/"),
        "",
        comment("# … 101 more findings"),
        "",
        bold("Observations:"),
        obs("crawl", "84 pages, 18 forms, 39 injection points"),
        obs("technology", "PHP 5.6.40 [language; unsupported]"),
        obs("technology", "WordPress 4.9.8 [cms; outdated]"),
        obs("technology", "jquery 1.12.4 [library; vulnerable]"),
        obs("stack", "nginx, php, wordpress, mysql (behind cloudflare)"),
        "",
        bold("108 findings, 1392 requests, 1m13.445s")
      ], gap: 70 }
    ],

    tls: [
      { cmd: "yawast tls tls-v1-0.badssl.com:1010" },
      { wait: 1200 },
      { out: [
        bold("yawast") + " 0.14.0 - tls://tls-v1-0.badssl.com:1010",
        "",
        finding("HIGH", "Neither TLS 1.2 nor TLS 1.3 Supported", "tls.protocol.no-modern"),
        field("at", "tls://tls-v1-0.badssl.com:1010"),
        field("details", "versions=TLS 1.0"),
        "",
        finding("MEDIUM", "Cipher Suites Without Forward Secrecy", "tls.cipher.no-forward-secrecy"),
        field("at", "tls://tls-v1-0.badssl.com:1010"),
        field("details", "count=4; suites=TLS_RSA_WITH_AES_256_CBC_SHA (TLS 1.0); TLS_RSA_WITH_CAMELLIA_256_CBC_SHA (TLS 1.0); …"),
        "",
        finding("MEDIUM", "Diffie-Hellman Group Below 2048 Bits", "tls.dh.weak"),
        field("at", "tls://tls-v1-0.badssl.com:1010"),
        field("evidence", "1024 bits"),
        "",
        finding("MEDIUM", "TLS 1.0 or 1.1 Enabled", "tls.protocol.deprecated"),
        field("at", "tls://tls-v1-0.badssl.com:1010"),
        field("item", "TLS 1.0"),
        "",
        finding("INFO", "TLS Heartbeat Extension Enabled", "tls.heartbeat"),
        field("at", "tls://tls-v1-0.badssl.com:1010"),
        field("details", "version=TLS 1.0"),
        "",
        comment("# … 3 more findings"),
        "",
        bold("Observations:"),
        obs("tls.connection", "tls-v1-0.badssl.com:1010: TLS 1.0"),
        obs("tls.protocol", "TLS 1.0: TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, TLS_DHE_RSA_WITH_AES_256_CBC_SHA, …"),
        obs("tls.groups", "TLS 1.2 and earlier: secp256r1"),
        obs("tls.dh", "tls-v1-0.badssl.com:1010: 1024"),
        obs("tls.revocation", "8deab52f11b0…: good"),
        "",
        bold("8 findings, 74 requests, 13.098s")
      ], gap: 80 }
    ],

    mail: [
      { cmd: "yawast mail example.net" },
      { wait: 1300 },
      { out: [
        bold("yawast") + " 0.14.0 - https://example.net/",
        "",
        finding("MEDIUM", "SPF Policy Fails to Evaluate", "mail.spf.permerror"),
        field("at", "https://example.net/"),
        field("details", "lookups=13; problems=more than 10 DNS-querying terms (13 lookups)"),
        "",
        finding("MEDIUM", "Mail Server Offers Login Without TLS", "mail.smtp.auth-plaintext"),
        field("at", "smtp://mx1.example.net:25"),
        field("details", "host=mx1.example.net:25; mechanisms=PLAIN LOGIN"),
        "",
        finding("LOW", "DMARC Policy Does Not Enforce", "mail.dmarc.not-enforcing"),
        field("at", "https://example.net/"),
        field("details", "pct=100; policy=none"),
        "",
        finding("LOW", "1024-bit DKIM Key", "mail.dkim.key-1024"),
        field("at", "https://example.net/"),
        field("item", "selector1"),
        field("details", "bits=1024; record_name=selector1._domainkey.example.net"),
        "",
        finding("INFO", "MTA-STS Policy in Testing Mode", "mail.mta-sts.testing"),
        field("at", "https://example.net/"),
        "",
        bold("Observations:"),
        obs("mail.mx", "mx1.example.net: 10: 203.0.113.25"),
        obs("mail.smtp", "mx1.example.net:25: mx1.example.net ESMTP Postfix (Debian)"),
        obs("mail.dmarc", "example.net: none"),
        obs("mail.dkim", "selector1._domainkey.example.net: rsa 1024"),
        obs("mail.client", "imap.example.net:993: imap"),
        "",
        bold("9 findings, 214 requests, 38.2s")
      ], gap: 80 }
    ],

    mcp: [
      { chat: "user", text: "Is the id parameter on https://shop.example.com/product?id=1 injectable?" },
      { wait: 700 },
      { chat: "tool", html: span("t-accent", "scan") + " " + esc('{"target": "https://shop.example.com/product?id=1", "checks": ["inject.sqli"], "options": {"param": ["id"]}}') +
        "\n" + span("t-ok", "✓ done") + esc(" · 4 requests · inject.sqli (high): id (query), error-based, MySQL") },
      { wait: 600 },
      { chat: "agent", text: "Yes — id is injectable. A single quote makes the page return a MySQL syntax error, so the value reaches the query unescaped (4 requests, no crawl). Switch that query to a parameterized one; I can re-run the same check after the fix." },
      { wait: 1200 },
      { chat: "user", text: "Which algorithms does the certificate chain on mail.example.com use?" },
      { wait: 700 },
      { chat: "tool", html: span("t-accent", "scan") + " " + esc('{"mode": "tls", "target": "mail.example.com:443", "checks": ["tls.certificate"]}') +
        "\n" + span("t-ok", "✓ done") + esc(" · tls.certificate observations: leaf ECDSA P-256 / ECDSA-SHA256, intermediate ECDSA P-384 / ECDSA-SHA384, root ECDSA P-384 / SHA256-RSA") },
      { wait: 600 },
      { chat: "agent", text: "The leaf uses an ECDSA P-256 key signed with ECDSA-SHA256; the intermediates use P-384 keys, one cross-signed with SHA256-RSA. No RSA-1024 or SHA-1 anywhere in the chain." }
    ]
  };

  var reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var sleep = function (ms, run) {
    return new Promise(function (resolve, reject) {
      setTimeout(function () { run.cancelled ? reject("cancelled") : resolve(); }, reduce ? 0 : ms);
    });
  };

  function Player(root) {
    this.root = root;
    this.body = root.querySelector(".term-body");
    this.tabs = Array.prototype.slice.call(root.querySelectorAll(".term-tab"));
    this.run = null;
    this.auto = true;
    var self = this;
    this.tabs.forEach(function (tab) {
      tab.addEventListener("click", function () { self.auto = false; self.play(tab.dataset.scene); });
    });
    root.querySelector(".term-replay").addEventListener("click", function () { self.auto = false; self.play(self.current); });
  }

  Player.prototype.line = function (html, cls) {
    var div = document.createElement("div");
    div.className = cls || "line";
    div.innerHTML = html;
    this.body.appendChild(div);
    this.body.scrollTop = this.body.scrollHeight;
    return div;
  };

  Player.prototype.play = function (name) {
    if (this.run) this.run.cancelled = true;
    var run = (this.run = { cancelled: false });
    this.current = name;
    this.tabs.forEach(function (t) { t.setAttribute("aria-selected", String(t.dataset.scene === name)); });
    this.body.innerHTML = "";
    this.body.setAttribute("aria-label", "Demo: " + name);
    var self = this;
    var steps = scenes[name] || [];
    var chain = Promise.resolve();
    steps.forEach(function (step) {
      chain = chain.then(function () { return self.step(step, run); });
    });
    chain.then(function () {
      if (run.cancelled) return;
      self.line('<span class="prompt">$ </span><span class="cursor"></span>');
      if (self.auto && !reduce && self.tabs.length > 1) {
        return sleep(5200, run).then(function () {
          var i = self.tabs.findIndex(function (t) { return t.dataset.scene === name; });
          self.play(self.tabs[(i + 1) % self.tabs.length].dataset.scene);
        });
      }
    }).catch(function () {});
  };

  Player.prototype.step = function (step, run) {
    var self = this;
    if (run.cancelled) return Promise.reject("cancelled");
    if (step.wait) {
      var spin = self.line('<span class="t-muted spinner"></span>');
      return sleep(step.wait, run).then(function () { spin.remove(); });
    }
    if (step.cmd) {
      var line = self.line('<span class="prompt">$ </span><span class="cmdtext"></span><span class="cursor"></span>');
      var target = line.querySelector(".cmdtext");
      var chars = step.cmd.split("");
      if (reduce) { target.textContent = step.cmd; line.querySelector(".cursor").remove(); return Promise.resolve(); }
      return chars.reduce(function (p, ch) {
        return p.then(function () {
          target.textContent += ch;
          return sleep(22 + Math.random() * 38, run);
        });
      }, sleep(350, run)).then(function () {
        return sleep(260, run);
      }).then(function () { line.querySelector(".cursor").remove(); });
    }
    if (step.out) {
      return step.out.reduce(function (p, html) {
        return p.then(function () { self.line(html); return sleep(step.gap || 60, run); });
      }, Promise.resolve());
    }
    if (step.chat) {
      var html = step.html || esc(step.text);
      if (step.chat === "agent" && !reduce && step.text) {
        var div = self.line("", "chat-agent");
        var words = step.text.split(" ");
        return words.reduce(function (p, w, i) {
          return p.then(function () {
            div.textContent += (i ? " " : "") + w;
            self.body.scrollTop = self.body.scrollHeight;
            return sleep(26, run);
          });
        }, Promise.resolve());
      }
      self.line(html, "chat-" + step.chat);
      return sleep(200, run);
    }
    return Promise.resolve();
  };

  document.addEventListener("DOMContentLoaded", function () {
    Array.prototype.forEach.call(document.querySelectorAll("[data-terminal]"), function (root) {
      var player = new Player(root);
      var first = root.dataset.start || "scan";
      if (reduce || !("IntersectionObserver" in window)) { player.play(first); return; }
      var io = new IntersectionObserver(function (entries) {
        if (entries.some(function (e) { return e.isIntersecting; })) { io.disconnect(); player.play(first); }
      }, { threshold: 0.25 });
      io.observe(root);
    });
  });
})();
