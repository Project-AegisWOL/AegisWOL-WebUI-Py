/* AegisWOL WebUI.Py — Minimal extensible CAPTCHA runtime */
(function () {
  "use strict";
  var loaded = {};

  function effectiveTheme(box) {
    var pref = (box.dataset.theme || "auto").toLowerCase();
    if (pref === "dark" || pref === "light") return pref;
    var b = document.body.classList;
    return b.contains("mdui-theme-layout-dark") ||
      (b.contains("mdui-theme-layout-auto") && matchMedia("(prefers-color-scheme: dark)").matches)
      ? "dark"
      : "light";
  }

  function findScriptByUrl(url) {
    var scripts = document.querySelectorAll("script[data-aw-cap]");
    for (var i = 0; i < scripts.length; i++) {
      if (scripts[i].dataset.awCap === url) return scripts[i];
    }
    return null;
  }

  function loadScript(url, cb) {
    if (!url) return cb();
    if (loaded[url]) return cb();
    var ex = findScriptByUrl(url);
    if (ex) return ex.addEventListener("load", cb, { once: true });
    var s = document.createElement("script");
    s.src = url;
    s.async = s.defer = true;
    s.dataset.awCap = url;
    s.addEventListener("load", function () { loaded[url] = 1; cb(); }, { once: true });
    s.addEventListener("error", function () { if (s.parentNode) s.parentNode.removeChild(s); }, { once: true });
    document.head.appendChild(s);
  }

  function syncBoxTheme(box) {
    var prov = box.dataset.provider;
    if ((prov === "recaptcha_v2" || prov === "hcaptcha") && box.dataset.theme === "auto") {
      var t = box.querySelector("[data-theme]");
      if (t && !t.querySelector("iframe")) {
        t.setAttribute("data-theme", effectiveTheme(box));
      }
    }
  }

  function syncAllThemes() {
    document.querySelectorAll('[data-aw-captcha-box="1"]').forEach(syncBoxTheme);
  }

  function findInputByName(form, name) {
    var inputs = form.querySelectorAll("input");
    for (var i = 0; i < inputs.length; i++) {
      if (inputs[i].name === name) return inputs[i];
    }
    return null;
  }

  function mountBox(box) {
    if (box.dataset.awInit) return;
    box.dataset.awInit = "1";
    var form = box.closest("form"), prov = box.dataset.provider, field = box.dataset.tokenField;

    // Resolve "auto" theme for providers that only accept light/dark
    syncBoxTheme(box);

    // Cap <cap-widget>: sync solve/reset to hidden field if needed
    var cap = box.querySelector("cap-widget");
    if (cap && form) {
      cap.addEventListener("solve", function (e) {
        var inp = findInputByName(form, field);
        if (!inp) { inp = document.createElement("input"); inp.type = "hidden"; inp.name = field; form.appendChild(inp); }
        if (e.detail && e.detail.token) inp.value = e.detail.token;
      });
    }

    // reCAPTCHA v3: execute on form submit and reset ready flag afterwards for safe retries
    var v3 = box.querySelector('input[data-aw-recaptcha-v3="1"]');
    if (v3 && form) {
      form.addEventListener("submit", function (e) {
        if (v3.dataset.ready) {
          delete v3.dataset.ready;
          return;
        }
        if (!window.grecaptcha || !window.grecaptcha.execute) return;
        e.preventDefault();
        window.grecaptcha.ready(function () {
          window.grecaptcha.execute(v3.dataset.sitekey, { action: v3.dataset.action || "submit" })
            .then(function (tok) {
              v3.value = tok || "";
              v3.dataset.ready = "1";
              if (form.requestSubmit) form.requestSubmit(); else form.submit();
            })
            .catch(function () {
              delete v3.dataset.ready;
              if (window.mdui && window.mdui.snackbar) {
                window.mdui.snackbar({ message: "CAPTCHA execution failed, please retry.", position: "bottom" });
              }
            });
        });
      });
    }

    // Load SDK script; if already loaded (e.g. after HTMX swap), explicitly render widget
    var wasLoaded = Boolean(box.dataset.scriptUrl && loaded[box.dataset.scriptUrl]);
    loadScript(box.dataset.scriptUrl, function () {
      if (!wasLoaded) return;
      var api = prov === "turnstile" ? window.turnstile : prov === "recaptcha_v2" ? window.grecaptcha : prov === "hcaptcha" ? window.hcaptcha : null;
      var el = box.querySelector(".cf-turnstile, .g-recaptcha, .h-captcha");
      if (api && api.render && el && !el.querySelector("iframe")) { try { api.render(el); } catch (_) {} }
    });
  }

  function mountAll(root) { (root || document).querySelectorAll('[data-aw-captcha-box="1"]').forEach(mountBox); }
  document.addEventListener("DOMContentLoaded", function () { mountAll(document); });
  document.addEventListener("htmx:afterSwap", function (e) {
    var t = e.detail && e.detail.target;
    mountAll((t && t.isConnected) ? t : (t && t.id ? document.getElementById(t.id) : null) || document);
  });
  document.addEventListener("htmx:historyRestore", function () { mountAll(document); });
  document.addEventListener("aw-theme-changed", syncAllThemes);
  if (window.matchMedia) {
    var mq = window.matchMedia("(prefers-color-scheme: dark)");
    if (mq.addEventListener) mq.addEventListener("change", syncAllThemes);
  }
})();
