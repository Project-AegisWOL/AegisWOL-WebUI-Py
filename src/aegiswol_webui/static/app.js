/* AegisWOL WebUI.Py — HTMX swaps, MD1 Dialog & TextField sync, and Alpine components */
(function () {
  "use strict";

  var DIALOG_FALLBACK_MS = 340;
  var activeDialog = null;
  var dialogOverlay = null;
  var closeTimer = null;
  var closeFinishFn = null;
  var resizeRaf = null;
  var resizeHandler = null;
  var keydownHandler = null;
  var pendingScroll = null;
  var pageRequestId = 0;

  function isZh() {
    return (document.documentElement.lang || "zh-CN").toLowerCase().indexOf("en") !== 0;
  }

  function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, function (ch) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch];
    });
  }

  function showToast(msg) {
    if (msg && window.mdui && window.mdui.snackbar) {
      // MDUI's snackbar builds its DOM with string concatenation (innerHTML), so
      // every message must be escaped here. Jinja's autoescaping is not enough:
      // data-* attributes are entity-decoded by the browser before dataset access,
      // which would otherwise turn ?msg=<img onerror=...> into executable markup.
      window.mdui.snackbar({ message: escapeHtml(msg), position: "bottom" });
    }
  }

  async function copyValue(button) {
    var block = button.closest("[data-aw-copy]");
    var source = block.querySelector("[data-aw-copy-source]");
    var status = block.querySelector("[data-aw-copy-status]");
    var isField = source instanceof HTMLTextAreaElement;
    status.textContent = "";
    try {
      if (navigator.clipboard) {
        await navigator.clipboard.writeText(isField ? source.value : source.textContent);
        status.textContent = status.dataset.awCopySuccess;
        return;
      }
    } catch (_) {
      // The clipboard API can be denied even on secure origins.
    }

    if (!button.isConnected || !source.getClientRects().length) return;
    if (isField) {
      source.focus({ preventScroll: true });
      source.select();
    } else {
      var selection = window.getSelection();
      if (selection) selection.selectAllChildren(source);
    }

    // Plain HTTP and older browsers may still support copying a selection.
    var copied = false;
    try {
      copied = document.execCommand("copy");
    } catch (_) {}
    if (copied) button.focus({ preventScroll: true });
    status.textContent = copied ? status.dataset.awCopySuccess : status.dataset.awCopyManual;
  }

  document.documentElement.classList.add("aw-copy-enabled");

  /*
   * Block MDUI's synthetic CustomEvent("input", { detail: { domLoadedEvent | reInit } }).
   * Alpine v3 x-model reads CustomEvent.detail as the input value, which would overwrite
   * bound fields with "[object Object]" and mark pristine required inputs invalid.
   */
  document.addEventListener("input", function (evt) {
    if (
      evt instanceof CustomEvent &&
      evt.detail &&
      typeof evt.detail === "object" &&
      ("domLoadedEvent" in evt.detail || "reInit" in evt.detail)
    ) {
      evt.stopImmediatePropagation();
    }
  }, true);

  function syncTextFields(root) {
    var scope = root && root.querySelectorAll ? root : document;
    scope.querySelectorAll(".mdui-textfield").forEach(function (field) {
      var input = field.querySelector(".mdui-textfield-input");
      if (!input) return;
      var val = input.value == null ? "" : String(input.value);
      field.classList.toggle("mdui-textfield-not-empty", val.length > 0);
      field.classList.toggle("mdui-textfield-disabled", Boolean(input.disabled));
      field.classList.remove("mdui-textfield-invalid-html5", "mdui-textfield-focus");

      if (input.tagName === "TEXTAREA" && input.offsetParent !== null) {
        input.style.height = "";
        if (input.scrollHeight > input.clientHeight) {
          input.style.height = input.scrollHeight + "px";
        }
      }

      var maxLen = input.getAttribute("maxlength");
      if (maxLen) {
        var counter = field.querySelector(".mdui-textfield-counter");
        if (!counter) {
          counter = document.createElement("div");
          counter.className = "mdui-textfield-counter";
          var counterNum = document.createElement("span");
          counterNum.className = "mdui-textfield-counter-inputed";
          counter.appendChild(counterNum);
          counter.appendChild(document.createTextNode(" / " + maxLen));
          field.appendChild(counter);
        }
        var num = counter.querySelector(".mdui-textfield-counter-inputed");
        if (num) num.textContent = String(val.length);
      }

      var hasBottom = Boolean(
        maxLen || field.querySelector(".mdui-textfield-helper, .mdui-textfield-error")
      );
      field.classList.toggle("mdui-textfield-has-bottom", hasBottom);
    });
  }

  function resolveDialog(target) {
    if (!target) return null;
    if (typeof target === "string") {
      return target.charAt(0) === "#" ? document.querySelector(target) : document.getElementById(target);
    }
    return target instanceof Element ? target : null;
  }

  function unbindDialogWindowListeners() {
    if (resizeHandler) {
      window.removeEventListener("resize", resizeHandler);
      resizeHandler = null;
    }
    if (resizeRaf) {
      window.cancelAnimationFrame(resizeRaf);
      resizeRaf = null;
    }
    if (keydownHandler) {
      document.removeEventListener("keydown", keydownHandler);
      keydownHandler = null;
    }
  }

  function clearPendingClose() {
    if (closeTimer) {
      window.clearTimeout(closeTimer);
      closeTimer = null;
    }
    if (closeFinishFn && closeFinishFn.el && closeFinishFn.onEnd) {
      closeFinishFn.el.removeEventListener("transitionend", closeFinishFn.onEnd);
    }
    closeFinishFn = null;
  }

  function resetDialogInlineStyles(el) {
    if (!el) return;
    el.style.display = "none";
    el.style.top = "";
    el.style.height = "";
    var content = el.querySelector(":scope > .mdui-dialog-content");
    if (content) content.style.height = "";
  }

  function readjustDialog(el) {
    if (!el || el.style.display === "none") return;
    var title = el.querySelector(":scope > .mdui-dialog-title");
    var content = el.querySelector(":scope > .mdui-dialog-content");
    var actions = el.querySelector(":scope > .mdui-dialog-actions");
    el.style.height = "";
    if (content) content.style.height = "";
    var h = el.offsetHeight;
    var top = Math.max(16, Math.round((window.innerHeight - h) / 2));
    el.style.top = top + "px";
    el.style.height = h + "px";
    if (content) {
      var titleH = title ? title.offsetHeight : 0;
      var actionsH = actions ? actions.offsetHeight : 0;
      content.style.height = Math.max(0, h - titleH - actionsH) + "px";
    }
  }

  function ensureDialogOverlay() {
    if (dialogOverlay && document.body.contains(dialogOverlay)) {
      return dialogOverlay;
    }
    var ov = document.createElement("div");
    ov.className = "mdui-overlay aw-dialog-overlay";
    ov.addEventListener("click", function (evt) {
      if (evt.target === ov && activeDialog) {
        AwDialog.close(activeDialog);
      }
    });
    document.body.appendChild(ov);
    dialogOverlay = ov;
    return ov;
  }

  function unlockBodyScroll() {
    document.body.classList.remove("mdui-locked");
    document.body.style.width = "";
    if (window.mdui && window.mdui.$ && window.mdui.$.unlockScreen) {
      window.mdui.$.unlockScreen(true);
    }
  }

  var AwDialog = {
    isOpen: function () {
      return Boolean(activeDialog && document.body.contains(activeDialog));
    },

    open: function (target) {
      var el = resolveDialog(target);
      if (!el) return false;

      if (activeDialog && activeDialog !== el) {
        this.forceCleanup();
      } else {
        clearPendingClose();
      }

      activeDialog = el;
      document.body.classList.add("mdui-locked");

      var ov = ensureDialogOverlay();
      void ov.offsetHeight;
      ov.classList.add("mdui-overlay-show");

      el.classList.remove("mdui-dialog-open");
      el.style.display = "block";
      syncTextFields(el);
      readjustDialog(el);
      void el.offsetHeight;

      window.requestAnimationFrame(function () {
        window.requestAnimationFrame(function () {
          if (activeDialog === el) {
            el.classList.add("mdui-dialog-open");
          }
        });
      });

      unbindDialogWindowListeners();
      resizeHandler = function () {
        if (resizeRaf) return;
        resizeRaf = window.requestAnimationFrame(function () {
          resizeRaf = null;
          if (activeDialog) readjustDialog(activeDialog);
        });
      };
      keydownHandler = function (evt) {
        if (evt.key === "Escape" && activeDialog) {
          evt.preventDefault();
          AwDialog.close(activeDialog);
        }
      };
      window.addEventListener("resize", resizeHandler);
      document.addEventListener("keydown", keydownHandler);
      return true;
    },

    close: function (target, onClosed) {
      var el = target ? resolveDialog(target) : activeDialog;
      if (!el) {
        if (onClosed) onClosed();
        return false;
      }

      clearPendingClose();
      unbindDialogWindowListeners();
      if (activeDialog === el) activeDialog = null;

      var wasVisible = el.style.display !== "none" && el.classList.contains("mdui-dialog-open");
      el.classList.remove("mdui-dialog-open");
      if (dialogOverlay) {
        dialogOverlay.classList.remove("mdui-overlay-show");
      }

      var finished = false;
      function finish() {
        if (finished) return;
        finished = true;
        clearPendingClose();
        resetDialogInlineStyles(el);
        if (!activeDialog) {
          if (dialogOverlay && dialogOverlay.parentNode) {
            dialogOverlay.parentNode.removeChild(dialogOverlay);
          }
          dialogOverlay = null;
          unlockBodyScroll();
        }
        if (onClosed) onClosed();
      }

      if (!wasVisible) {
        finish();
        return true;
      }

      var onEnd = function (evt) {
        if (evt.target === el && (evt.propertyName === "opacity" || evt.propertyName === "transform")) {
          finish();
        }
      };
      closeFinishFn = { el: el, onEnd: onEnd };
      el.addEventListener("transitionend", onEnd);
      closeTimer = window.setTimeout(finish, DIALOG_FALLBACK_MS);
      return true;
    },

    forceCleanup: function () {
      clearPendingClose();
      unbindDialogWindowListeners();
      activeDialog = null;
      document.querySelectorAll(".mdui-dialog").forEach(function (d) {
        d.classList.remove("mdui-dialog-open");
        resetDialogInlineStyles(d);
      });
      document.querySelectorAll(".mdui-overlay").forEach(function (ov) {
        if (ov.parentNode) ov.parentNode.removeChild(ov);
      });
      dialogOverlay = null;
      if (window.mdui && window.mdui.$ && window.mdui.$.hideOverlay) {
        window.mdui.$.hideOverlay(true);
      }
      unlockBodyScroll();
    }
  };

  function closeMobileDrawer() {
    if (window.innerWidth >= 1024) return;
    var drawer = document.getElementById("main-drawer");
    if (drawer) drawer.classList.remove("mdui-drawer-open");
    if (!AwDialog.isOpen()) {
      if (window.mdui && window.mdui.$ && window.mdui.$.hideOverlay) {
        window.mdui.$.hideOverlay(true);
      }
      document.querySelectorAll(".mdui-overlay:not(.aw-dialog-overlay)").forEach(function (ov) {
        if (ov.parentNode) ov.parentNode.removeChild(ov);
      });
      unlockBodyScroll();
    }
  }

  document.addEventListener("click", function (evt) {
    var copyBtn = evt.target && evt.target.closest ? evt.target.closest("[data-aw-copy-button]") : null;
    if (copyBtn) {
      copyValue(copyBtn);
      return;
    }
    var openBtn = evt.target && evt.target.closest ? evt.target.closest("[data-aw-dialog]") : null;
    if (openBtn) {
      evt.preventDefault();
      AwDialog.open(openBtn.getAttribute("data-aw-dialog"));
      return;
    }
    var closeBtn = evt.target && evt.target.closest
      ? evt.target.closest("[data-aw-dialog-close]")
      : null;
    if (closeBtn) {
      var dlg = closeBtn.closest(".mdui-dialog");
      if (dlg) {
        evt.preventDefault();
        AwDialog.close(dlg);
      }
    }
  });

  function applyThemeMode(mode, icon, title) {
    if (!mode) return;
    var body = document.body;
    body.classList.remove("mdui-theme-layout-dark", "mdui-theme-layout-auto");
    if (mode === "dark") {
      body.classList.add("mdui-theme-layout-dark");
    } else if (mode === "system") {
      body.classList.add("mdui-theme-layout-auto");
    }
    body.dataset.theme = mode;
    var shell = document.getElementById("app-shell");
    if (shell) shell.dataset.theme = mode;
    if (icon) {
      var ic = document.getElementById("aw-theme-icon");
      if (ic) ic.textContent = icon;
    }
    if (title) {
      var btn = document.getElementById("aw-theme-btn");
      if (btn) btn.title = title;
    }
  }

  function replaceClassPrefix(el, prefix, nextClass) {
    Array.from(el.classList).forEach(function (cls) {
      if (cls.indexOf(prefix) === 0) el.classList.remove(cls);
    });
    if (nextClass) el.classList.add(nextClass);
  }

  function syncBodyFromShell() {
    var shell = document.getElementById("app-shell");
    if (!shell) return;
    var body = document.body;
    body.classList.toggle("mdui-drawer-body-left", shell.dataset.hasUser === "1");
    var csrf = shell.dataset.csrfToken || "";
    if (csrf) {
      body.setAttribute("hx-headers", JSON.stringify({ "X-CSRF-Token": csrf }));
    } else {
      body.removeAttribute("hx-headers");
    }
    if (shell.dataset.locale) {
      document.documentElement.lang = shell.dataset.locale;
    }
    if (shell.dataset.theme) {
      applyThemeMode(shell.dataset.theme);
    }
    if (shell.dataset.palette) {
      body.dataset.palette = shell.dataset.palette;
      replaceClassPrefix(body, "aw-palette-", "aw-palette-" + shell.dataset.palette);
    }
    if (shell.dataset.mduiPrimary) {
      replaceClassPrefix(body, "mdui-theme-primary-", "mdui-theme-primary-" + shell.dataset.mduiPrimary);
    }
    if (shell.dataset.mduiAccent) {
      replaceClassPrefix(body, "mdui-theme-accent-", "mdui-theme-accent-" + shell.dataset.mduiAccent);
    }
  }

  function cleanPageUrl(path) {
    var url = new URL(path, window.location.href);
    if (!url.searchParams.has("msg") && !url.searchParams.has("lang")) return path;
    url.searchParams.delete("msg");
    url.searchParams.delete("lang");
    return url.pathname + url.search + url.hash;
  }

  function flushMainMeta() {
    var main = document.getElementById("main-content");
    if (!main) return;
    if (main.dataset.activeNav) {
      window.dispatchEvent(new CustomEvent("aw-nav-sync", { detail: main.dataset.activeNav }));
    }
    if (main.dataset.langSwitchUrl) {
      var langLink = document.getElementById("aw-lang-switch");
      if (langLink) langLink.setAttribute("href", main.dataset.langSwitchUrl);
    }
    if (main.dataset.currentUrl) {
      var themeRet = document.getElementById("aw-theme-return");
      if (themeRet) themeRet.value = main.dataset.currentUrl;
    }
    if (main.dataset.flashMsg) {
      showToast(main.dataset.flashMsg);
      main.dataset.flashMsg = "";
    }
  }

  var alpineRegistered = false;
  function registerAlpineComponents() {
    if (alpineRegistered || !window.Alpine) return;
    alpineRegistered = true;

    Alpine.data("appShell", function (initialNav) {
      return { activeNav: initialNav };
    });

    Alpine.data("devicesPage", function () {
      return {
        routers: [],
        routerError: "",
        edit: {},
        _fetchSeq: 0,
        fetchRouters: function (serverId) {
          var self = this;
          var seq = ++self._fetchSeq;
          self.routerError = "";
          if (!serverId) { self.routers = []; return; }
          fetch("/api/ui/servers/" + encodeURIComponent(serverId) + "/routers-json")
            .then(function (r) {
              if (!r.ok) {
                throw new Error("HTTP " + r.status);
              }
              return r.json();
            })
            .then(function (data) {
              if (seq !== self._fetchSeq) return;
              self.routers = (data && data.clients) || [];
              if (data && data.error && data.error.message) {
                self.routerError = String(data.error.message);
              }
            })
            .catch(function () {
              if (seq !== self._fetchSeq) return;
              self.routers = [];
              self.routerError = isZh()
                ? "无法加载网关节点列表，可手动输入节点 ID"
                : "Failed to load router list; you can still enter a client_id manually.";
            });
        },
        syncRoutersFromDialog: function (dialogId) {
          var dlg = document.getElementById(dialogId);
          var sel = dlg ? dlg.querySelector('select[name="server_id"]') : null;
          if (sel && sel.value) this.fetchRouters(sel.value);
        },
        openEdit: function (device) {
          this.edit = Object.assign({}, device, {
            ttl_seconds: device.ttl_seconds == null ? "" : String(device.ttl_seconds),
            port: device.port == null ? "" : String(device.port),
            group_name: device.group_name || "",
            notes: device.notes || "",
            is_favorite: Boolean(device.is_favorite)
          });
          this.fetchRouters(this.edit.server_id);
          this.$nextTick(function () {
            AwDialog.open("dlg-edit-device");
          });
        },
        closeOnSuccess: function (dialogId, formEl, evt) {
          var d = evt && evt.detail;
          if (!d || !d.successful || (d.xhr && d.xhr.getResponseHeader("X-AW-Error"))) return;
          if (formEl) {
            formEl.reset();
            syncTextFields(formEl);
          }
          AwDialog.close(dialogId);
        }
      };
    });

    Alpine.data("captchaAdmin", function (rootEl) {
      var host = rootEl || document;
      var init = JSON.parse((host.querySelector('[data-role="initial"]') || {}).textContent || "{}");
      var presets = JSON.parse((host.querySelector('[data-role="presets"]') || {}).textContent || "{}");
      return {
        presets: presets,
        enabled: Boolean(init.enabled),
        provider: init.provider || "custom",
        showAdvanced: (init.provider || "custom") === "custom",
        script_url: init.script_url || "",
        widget_html: init.widget_html || "",
        widget_options: init.widget_options || "",
        token_field: init.token_field || "captcha_token",
        verify_url: init.verify_url || "",
        verify_format: init.verify_format || "json",
        verify_options: init.verify_options || "",
        csp_origins: init.csp_origins || "",
        applyPreset: function () {
          var p = this.presets[this.provider];
          if (!p) return;
          ["script_url", "widget_html", "widget_options", "token_field", "verify_url", "verify_format", "verify_options", "csp_origins"]
            .forEach(function (k) { this[k] = p[k] || ""; }, this);
          if (this.provider === "custom") this.showAdvanced = true;
        }
      };
    });
  }

  document.addEventListener("alpine:init", registerAlpineComponents);
  if (window.Alpine) registerAlpineComponents();

  var inFlightRequests = new Set();
  function isBackgroundRequest(evt) {
    var path = evt && evt.detail && evt.detail.pathInfo && evt.detail.pathInfo.requestPath;
    if (!path && evt && evt.detail && evt.detail.requestConfig) {
      path = evt.detail.requestConfig.path;
    }
    return Boolean(path && (path.indexOf("/poll") !== -1 || path.indexOf("/ui/router-pills") !== -1));
  }
  function renderLoadingBar() {
    var bar = document.getElementById("aw-progress");
    if (bar) bar.classList.toggle("htmx-request", inFlightRequests.size > 0);
  }
  function releaseInFlight(evt) {
    var xhr = evt && evt.detail && evt.detail.xhr;
    if (xhr && inFlightRequests.delete(xhr)) {
      renderLoadingBar();
    }
  }

  document.addEventListener("htmx:configRequest", function (evt) {
    var link = evt.detail.elt;
    if (link.id === "aw-lang-switch") {
      // hx-boost captures the original href. The toolbar survives main-content swaps.
      evt.detail.path = link.getAttribute("href");
    }
  });

  document.addEventListener("htmx:beforeHistoryUpdate", function (evt) {
    var update = evt.detail.history;
    update.path = cleanPageUrl(update.path);
  });

  document.addEventListener("htmx:beforeRequest", function (evt) {
    var xhr = evt && evt.detail && evt.detail.xhr;
    var target = evt.detail.target;
    if (xhr && target && (target.id === "main-content" || target.id === "app-shell")) {
      var requestId = ++pageRequestId;
      var source = evt.detail.elt;
      // A form can finish after another page opens, including when its source is detached.
      var ignoreStaleResponse = function (response) {
        if (response.detail.xhr === xhr && requestId !== pageRequestId) {
          response.preventDefault();
        }
      };
      source.addEventListener("htmx:beforeOnLoad", ignoreStaleResponse);
      xhr.addEventListener("loadend", function () {
        source.removeEventListener("htmx:beforeOnLoad", ignoreStaleResponse);
      }, { once: true });
    }
    if (xhr && !isBackgroundRequest(evt)) {
      inFlightRequests.add(xhr);
      renderLoadingBar();
    }
  });
  ["htmx:afterRequest", "htmx:abort", "htmx:timeout"].forEach(function (name) {
    document.addEventListener(name, releaseInFlight);
  });
  document.addEventListener("htmx:sendError", function (evt) {
    releaseInFlight(evt);
    if (!isBackgroundRequest(evt)) {
      showToast(isZh() ? "网络请求失败，请检查连接后重试" : "Network request failed. Please try again.");
    }
  });
  document.addEventListener("htmx:responseError", function (evt) {
    if (isBackgroundRequest(evt)) return;
    var xhr = evt.detail && evt.detail.xhr;
    if (!xhr) return;
    if (xhr.getResponseHeader("HX-Trigger") || xhr.getResponseHeader("HX-Redirect")) return;
    var ct = xhr.getResponseHeader("content-type") || "";
    if ((xhr.status === 400 || xhr.status === 401) && ct.indexOf("text/html") !== -1) return;
    var msg = "";
    if (ct.indexOf("application/json") !== -1 && xhr.responseText) {
      try {
        var parsed = JSON.parse(xhr.responseText);
        if (parsed && parsed.error && parsed.error.message) msg = parsed.error.message;
      } catch (_) {}
    }
    if (!msg) {
      msg = isZh()
        ? "操作失败（HTTP " + xhr.status + "），请刷新后重试"
        : "Request failed (HTTP " + xhr.status + "). Please refresh and try again.";
    }
    showToast(msg);
  });

  document.addEventListener("htmx:beforeSwap", function (evt) {
    var xhr = evt.detail && evt.detail.xhr;
    if (xhr && (xhr.status === 400 || xhr.status === 401)) {
      var ct = xhr.getResponseHeader("content-type") || "";
      if (ct.indexOf("text/html") !== -1) {
        evt.detail.shouldSwap = true;
        evt.detail.isError = false;
      }
    }
    var tgt = evt.detail && evt.detail.target;
    if (evt.detail && evt.detail.shouldSwap && tgt && (tgt.id === "main-content" || tgt.id === "app-shell")) {
      var pageCsp = document.querySelector('meta[name="aw-page-csp"]');
      var responseCsp = xhr && xhr.getResponseHeader("Content-Security-Policy");
      if (pageCsp && responseCsp && pageCsp.content !== responseCsp &&
          xhr.responseURL && xhr.responseText.includes('data-aw-captcha-box="1"')) {
        // A fragment swap keeps the document's original policy. Reload as a GET
        // so newly enabled providers can load under the policy on the response.
        evt.preventDefault();
        window.location.assign(xhr.responseURL);
        return;
      }
      pendingScroll = {
        pathname: window.location.pathname,
        cursor: new URLSearchParams(window.location.search).get("cursor") || "",
        y: window.scrollY
      };
      closeMobileDrawer();
      if (AwDialog.isOpen()) {
        AwDialog.forceCleanup();
      }
    }
  });

  document.addEventListener("htmx:afterSwap", function (evt) {
    var target = evt.detail && evt.detail.target ? evt.detail.target : document.body;
    if (target.id === "app-shell") {
      syncBodyFromShell();
    }
    if (target.id === "main-content" || target.id === "app-shell") {
      var nextCursor = new URLSearchParams(window.location.search).get("cursor") || "";
      var keepScroll = Boolean(
        pendingScroll &&
        window.location.pathname === pendingScroll.pathname &&
        nextCursor === pendingScroll.cursor
      );
      window.scrollTo(0, keepScroll ? pendingScroll.y : 0);
      pendingScroll = null;
      closeMobileDrawer();
    }
    var liveTarget = (target && target.isConnected)
      ? target
      : (target && target.id ? document.getElementById(target.id) : null) || document;
    if (window.mdui && window.mdui.mutation) {
      window.mdui.mutation(liveTarget);
    }
    syncTextFields(liveTarget);
    flushMainMeta();
  });

  document.addEventListener("aw-theme-changed", function (evt) {
    var d = evt && evt.detail;
    if (d && d.mode) {
      applyThemeMode(d.mode, d.icon, d.title);
    }
  });

  document.addEventListener("showToast", function (evt) {
    if (evt.detail && evt.detail.message) showToast(evt.detail.message);
  });

  window.addEventListener("DOMContentLoaded", function () {
    // Remove snapshots from earlier releases, including when the current page skips history saving.
    try {
      window.localStorage.removeItem("htmx-history-cache");
    } catch (_) {}
    var path = window.location.pathname + window.location.search + window.location.hash;
    var cleanPath = cleanPageUrl(path);
    if (path !== cleanPath) history.replaceState(history.state, "", cleanPath);
    syncBodyFromShell();
    flushMainMeta();
    syncTextFields(document);
  });
})();
