// SPDX-License-Identifier: GPL-3.0-or-later
//
// Entropy-AV Content Protection — anti-phishing + search result rating
// Injected as content_script on all URLs (phishing) and search engines (rating).

(function () {
  "use strict";

  if (window.top !== window.self) return; // skip frames

  const api = typeof browser !== "undefined" && browser.runtime ? browser : chrome;

  var settings = { antiPhishing: true, searchRating: true };

  // Fetch settings from background
  try {
    api.runtime.sendMessage({ command: "get_settings" }, function (resp) {
      if (resp && resp.settings) {
        settings.antiPhishing = resp.settings.antiPhishing !== false;
        settings.searchRating = resp.settings.searchRating !== false;
      }
    });
  } catch (e) {}

  // ───── Anti-phishing: detect password forms pointing to suspicious domains ─────

  function getDomain(url) {
    try { return new URL(url).hostname.replace(/^www\./, ""); } catch (e) { return ""; }
  }

  function isHomograph(displayed, actual) {
    if (!displayed || !actual) return false;
    if (displayed === actual) return false;
    // Detect common typosquatting: replace chars
    var normalized = displayed
      .replace(/0/g, "o").replace(/1/g, "l").replace(/5/g, "s")
      .replace(/rn/g, "m").replace(/vv/g, "w");
    return normalized === actual;
  }

  function checkPhishing() {
    var passwordInputs = document.querySelectorAll('input[type="password"]');
    if (passwordInputs.length === 0) return;

    var forms = new Set();
    passwordInputs.forEach(function (inp) {
      var f = inp.closest("form");
      if (f) forms.add(f);
    });

    forms.forEach(function (form) {
      var actionUrl = form.action || "";
      if (!actionUrl || actionUrl === "javascript:void(0)") return;

      var actionDomain = getDomain(actionUrl);
      var pageDomain = getDomain(location.href);

      if (actionDomain && pageDomain && actionDomain !== pageDomain) {
        var isHomographAttack = isHomograph(pageDomain, actionDomain);

        api.runtime.sendMessage({
          command: "phishing_form_detected",
          pageUrl: location.href,
          formAction: actionUrl,
          formDomain: actionDomain,
          pageDomain: pageDomain,
          homograph: isHomographAttack
        });

        // Visual warning on the form
        form.style.outline = "3px solid #ef4444";
        form.style.position = "relative";
        var warn = document.createElement("div");
        warn.textContent = "\u26A0 Entropy-AV: suspicious form \u2014 data goes to " + actionDomain;
        warn.style.cssText =
          "background:#ef4444;color:#fff;padding:6px 12px;font-size:13px;" +
          "font-weight:600;border-radius:4px;margin-bottom:8px;text-align:center;";
        form.parentNode.insertBefore(warn, form);
      }
    });
  }

  // ───── Search engine result rating ────────────────────────────────────────────

  var SEARCH_SELECTORS = {
    "google.com":       "#search a[href]:not(.g a)",
    "bing.com":         "#b_results a[href]",
    "duckduckgo.com":   ".result__a, .result-title"
  };

  var searchHost = null;
  for (var host in SEARCH_SELECTORS) {
    if (location.hostname.indexOf(host) !== -1) {
      searchHost = host;
      break;
    }
  }

  function annotateResults() {
    if (!searchHost) return;
    var selector = SEARCH_SELECTORS[searchHost];
    var links = document.querySelectorAll(selector);
    var urls = [];
    var linkMap = [];

    links.forEach(function (a) {
      var href = a.href || a.getAttribute("href");
      if (!href) return;
      try { href = new URL(href, location.href).href; } catch (e) { return; }
      if (urls.indexOf(href) === -1) {
        urls.push(href);
        linkMap.push({ el: a, url: href });
      }
    });

    if (urls.length === 0) return;

    api.runtime.sendMessage(
      { command: "batch_check_urls", urls: urls },
      function (response) {
        if (!response || !response.results) return;
        response.results.forEach(function (r) {
          for (var i = 0; i < linkMap.length; i++) {
            if (linkMap[i].url === r.url) {
              var icon = document.createElement("span");
              icon.style.cssText =
                "display:inline-block;width:14px;height:14px;border-radius:50%;" +
                "margin-right:4px;flex-shrink:0;vertical-align:middle;";
              if (r.threat) {
                icon.style.background = "#ef4444";
                icon.title = "Entropy-AV: " + (r.threatName || "threat");
              } else if (r.checked) {
                icon.style.background = "#22c55e";
                icon.title = "Entropy-AV: safe";
              }
              linkMap[i].el.parentNode.insertBefore(icon, linkMap[i].el);
              break;
            }
          }
        });
      }
    );
  }

  // ───── MutationObserver for dynamically loaded results (infinite scroll) ─────

  var annotateTimer = null;
  function debouncedAnnotate() {
    if (annotateTimer) clearTimeout(annotateTimer);
    annotateTimer = setTimeout(annotateResults, 800);
  }

  if (searchHost) {
    var observer = new MutationObserver(debouncedAnnotate);
    observer.observe(document.body || document.documentElement, {
      childList: true, subtree: true
    });
  }

  // ───── Run on load ────────────────────────────────────────────────────────────

  function run() {
    if (settings.antiPhishing) checkPhishing();
    if (settings.searchRating) annotateResults();
  }

  if (document.readyState === "complete") {
    run();
  } else {
    window.addEventListener("load", run);
  }
})();
