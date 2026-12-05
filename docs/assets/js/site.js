/* yawast.com: theme, navigation, copy buttons, tabs, and reference filters. */
(function () {
  "use strict";
  var root = document.documentElement;

  function isDark() {
    var t = root.getAttribute("data-theme");
    if (t) return t === "dark";
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  }

  var copyIcon = '<svg class="icon-copy" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="8.5" y="8.5" width="12" height="12" rx="2.2"/><path d="M15.5 8.5V5.7a2.2 2.2 0 0 0-2.2-2.2H5.7a2.2 2.2 0 0 0-2.2 2.2v7.6a2.2 2.2 0 0 0 2.2 2.2h2.8"/></svg>' +
    '<svg class="icon-check" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4.5 12.5l5 5 10-11"/></svg>';

  function copyText(button, text) {
    var done = function () {
      button.classList.add("copied");
      button.setAttribute("aria-label", "Copied");
      setTimeout(function () { button.classList.remove("copied"); button.setAttribute("aria-label", "Copy"); }, 1600);
    };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done);
    } else {
      var ta = document.createElement("textarea");
      ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
      document.body.appendChild(ta); ta.select();
      try { document.execCommand("copy"); done(); } catch (e) {}
      ta.remove();
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    // Theme toggle: remembers an explicit choice.
    Array.prototype.forEach.call(document.querySelectorAll(".theme-toggle"), function (b) {
      b.addEventListener("click", function () {
        var next = isDark() ? "light" : "dark";
        root.setAttribute("data-theme", next);
        try { localStorage.setItem("theme", next); } catch (e) {}
      });
    });

    // Mobile menu.
    var toggle = document.querySelector(".menu-toggle"), nav = document.getElementById("site-nav");
    if (toggle && nav) {
      toggle.addEventListener("click", function () {
        var open = nav.classList.toggle("open");
        toggle.setAttribute("aria-expanded", String(open));
      });
    }

    // Copy buttons for commands (data-copy) ...
    Array.prototype.forEach.call(document.querySelectorAll(".copy[data-copy]"), function (b) {
      b.addEventListener("click", function () { copyText(b, b.getAttribute("data-copy")); });
    });
    // ... and for every code block in the docs.
    Array.prototype.forEach.call(document.querySelectorAll(".prose div.highlighter-rouge"), function (block) {
      var pre = block.querySelector("pre");
      if (!pre) return;
      var b = document.createElement("button");
      b.type = "button"; b.className = "copy code-copy"; b.setAttribute("aria-label", "Copy"); b.innerHTML = copyIcon;
      b.addEventListener("click", function () {
        copyText(b, pre.innerText.replace(/^\$ /gm, "").replace(/\n$/, ""));
      });
      block.appendChild(b);
    });

    // Tabs (role="tablist").
    Array.prototype.forEach.call(document.querySelectorAll("[role=tablist][data-tabs]"), function (list) {
      var tabs = Array.prototype.slice.call(list.querySelectorAll("[role=tab]"));
      var select = function (tab) {
        tabs.forEach(function (t) {
          var on = t === tab;
          t.setAttribute("aria-selected", String(on));
          t.tabIndex = on ? 0 : -1;
          document.getElementById(t.getAttribute("aria-controls")).hidden = !on;
        });
      };
      tabs.forEach(function (t, i) {
        t.addEventListener("click", function () { select(t); });
        t.addEventListener("keydown", function (e) {
          var d = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
          if (d) { var n = tabs[(i + d + tabs.length) % tabs.length]; n.focus(); select(n); }
        });
      });
    });

    // Heading anchors in the docs.
    Array.prototype.forEach.call(document.querySelectorAll(".prose h2[id], .prose h3[id]"), function (h) {
      var a = document.createElement("a");
      a.className = "anchor"; a.href = "#" + h.id; a.setAttribute("aria-label", "Link to this section"); a.textContent = "#";
      h.appendChild(a);
    });

    // Reference filters (checks and rules).
    Array.prototype.forEach.call(document.querySelectorAll("[data-filter]"), function (bar) {
      var list = document.getElementById(bar.getAttribute("data-filter"));
      var items = Array.prototype.slice.call(list.children);
      var q = bar.querySelector("input[type=search]");
      var selects = Array.prototype.slice.call(bar.querySelectorAll("select"));
      var count = bar.querySelector(".filter-count");
      var apply = function () {
        var text = q.value.trim().toLowerCase(), shown = 0;
        items.forEach(function (it) {
          var ok = !text || it.getAttribute("data-text").indexOf(text) >= 0;
          selects.forEach(function (s) {
            if (s.value && (" " + it.getAttribute("data-" + s.name) + " ").indexOf(" " + s.value + " ") < 0) ok = false;
          });
          it.hidden = !ok;
          if (ok) shown++;
        });
        count.textContent = shown + " of " + items.length;
      };
      q.addEventListener("input", apply);
      selects.forEach(function (s) { s.addEventListener("change", apply); });
      if (location.hash.length > 1 && !document.getElementById(location.hash.slice(1))) {
        q.value = decodeURIComponent(location.hash.slice(1));
      }
      apply();
    });
  });
})();
