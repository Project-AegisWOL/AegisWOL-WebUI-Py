/* CAPTCHA form lifecycle and configurable browser adapters. */
(function () {
  "use strict";

  const boxSelector = '[data-aw-captcha-box="1"]';
  const scripts = new Map();
  const mounted = new WeakMap();
  let nextCallback = 0;

  function valueAt(object, path) {
    return path.split(".").reduce((value, key) => value?.[key], object);
  }

  function loadScript(url, params = {}) {
    if (!url) return Promise.resolve();
    const source = new URL(url, document.baseURI);
    for (const [name, value] of Object.entries(params)) source.searchParams.set(name, value);
    const key = source.href;
    if (scripts.has(key)) return scripts.get(key);

    const ready = new Promise((resolve, reject) => {
      const script = document.createElement("script");
      const callback = "awCaptchaReady_" + ++nextCallback;
      const callbackParams = Object.keys(params).filter(name => params[name] === "{{onload}}");
      const timer = setTimeout(() => complete(new Error("CAPTCHA script timed out")), 20000);
      function complete(error) {
        clearTimeout(timer);
        delete window[callback];
        script.onerror = null;
        if (error) {
          script.remove();
          scripts.delete(key);
          reject(error);
        } else {
          resolve();
        }
      }
      if (callbackParams.length) {
        window[callback] = () => complete();
        for (const name of callbackParams) source.searchParams.set(name, callback);
      } else {
        script.onload = () => complete();
      }
      script.async = true;
      script.src = source.href;
      script.onerror = () => complete(new Error("CAPTCHA script failed to load"));
      document.head.appendChild(script);
    });
    scripts.set(key, ready);
    return ready;
  }

  async function withTimeout(operation) {
    let timer;
    try {
      return await Promise.race([
        operation,
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(new Error("CAPTCHA operation timed out")), 15000);
        })
      ]);
    } finally {
      clearTimeout(timer);
    }
  }

  function theme(box) {
    const preference = box.dataset.theme;
    if (preference !== "auto") return preference;
    const classes = document.body.classList;
    return classes.contains("mdui-theme-layout-dark") ||
      (classes.contains("mdui-theme-layout-auto") && matchMedia("(prefers-color-scheme: dark)").matches)
      ? "dark"
      : "light";
  }

  const adapters = {
    form({ element, options, setToken, signal }) {
      if (options.token_event) {
        element.addEventListener(options.token_event, event => {
          setToken(valueAt(event, options.token_path || "detail"));
        }, { signal });
      }
      if (options.reset_event) {
        element.addEventListener(options.reset_event, () => setToken(""), { signal });
      }
      return { reset: () => element[options.reset_method]?.() };
    },

    render({ element, options, theme }) {
      if (element.querySelector("iframe")) return {};
      const api = valueAt(window, options.api);
      if (options.resolve_theme) element.dataset.theme = theme;
      const id = api.render(element);
      return {
        reset: () => api[options.reset_method]?.(id),
        destroy: () => api[options.remove_method]?.(id)
      };
    },

    execute({ element, box, options }) {
      const api = valueAt(window, options.api);
      return {
        async execute() {
          if (api.ready) await new Promise(resolve => api.ready(resolve));
          return api.execute(element.dataset.sitekey, { action: box.dataset.action });
        }
      };
    }
  };

  function findTokenField(root, name) {
    return Array.from(root.querySelectorAll("input[name], textarea[name]"))
      .find(input => input.name === name && !input.disabled);
  }

  function notify(message) {
    document.dispatchEvent(new CustomEvent("showToast", { detail: { message } }));
  }

  function mountBox(box) {
    const form = box.closest("form");
    if (!form || mounted.has(box)) return;

    const options = JSON.parse(box.dataset.widgetOptions || "{}");
    const element = options.selector ? box.querySelector(options.selector) : box;
    const adapterName = element ? options.adapter || "form" : "form";
    const field = box.dataset.tokenField;
    const sourceField = options.response_field || field;
    const controller = new AbortController();
    const { signal } = controller;
    let ready;
    let adapter;
    let token;
    let submitted = false;
    let pending = false;

    function setToken(value) {
      if (!signal.aborted) token = typeof value === "string" ? value : "";
    }

    function getToken() {
      return (token ?? (findTokenField(box, sourceField)?.value ||
        findTokenField(form, field)?.value || "")).trim();
    }

    function start() {
      if (ready) return ready;
      const context = {
        box, element: element || box, options, signal, setToken, loadScript, theme: theme(box)
      };
      // Listen for form widget events before its script runs.
      if (adapterName === "form") adapter ||= adapters.form(context);
      ready = loadScript(box.dataset.scriptUrl, element ? options.script_params : undefined)
        .then(async () => {
          if (adapter || signal.aborted) return;
          const factory = Object.hasOwn(adapters, adapterName)
            ? adapters[adapterName]
            : valueAt(window, adapterName);
          adapter = await factory(context);
          if (signal.aborted) adapter?.destroy?.();
        })
        .catch(error => {
          ready = undefined;
          throw error;
        });
      return ready;
    }

    function reset() {
      submitted = false;
      token = undefined;
      const input = findTokenField(box, sourceField) || findTokenField(form, field);
      if (input) input.value = "";
      adapter?.reset?.();
    }

    mounted.set(box, reset);
    box.addEventListener("htmx:beforeCleanupElement", event => {
      if (event.target !== box) return;
      controller.abort();
      adapter?.destroy?.();
      mounted.delete(box);
    }, { signal });
    form.addEventListener("formdata", event => {
      const value = getToken();
      if (!value) return;
      event.formData.set(field, value);
      if (field !== sourceField) event.formData.delete(sourceField);
    }, { signal });
    form.addEventListener("htmx:afterRequest", event => {
      if (event.target === form && box.isConnected) reset();
    }, { signal });

    form.addEventListener("submit", async event => {
      if (event.defaultPrevented) return;
      if (!pending && !submitted && getToken()) {
        submitted = true;
        return;
      }
      // HTMX reads FormData on the form. Intercept before it handles the event.
      event.preventDefault();
      event.stopImmediatePropagation();
      if (pending || submitted) return;
      pending = true;
      try {
        await start();
        if (signal.aborted || !form.isConnected) return;
        if (!getToken() && adapter?.execute) {
          setToken(await withTimeout(Promise.resolve(adapter.execute())));
          if (!signal.aborted && !getToken()) throw new Error("Missing CAPTCHA token");
        }
        if (signal.aborted || !form.isConnected) return;
        if (!getToken()) return notify(box.dataset.requiredMessage);
        // The second submit follows the normal path with the token available.
        pending = false;
        form.requestSubmit(event.submitter);
      } catch (_) {
        if (!signal.aborted) notify(box.dataset.failedMessage);
      } finally {
        pending = false;
        if (adapter?.execute) token = undefined;
      }
    }, { capture: true, signal });

    start().catch(() => {});
  }

  function mountAll(root) {
    if (root.matches?.(boxSelector)) mountBox(root);
    root.querySelectorAll(boxSelector).forEach(mountBox);
  }

  document.addEventListener("DOMContentLoaded", () => mountAll(document));
  document.addEventListener("htmx:afterSwap", event => {
    const target = event.detail.target;
    mountAll((target?.isConnected ? target : document.getElementById(target?.id)) || document);
  });
  document.addEventListener("htmx:historyRestore", () => mountAll(document));
  window.addEventListener("pageshow", event => {
    if (event.persisted) {
      document.querySelectorAll(boxSelector).forEach(box => mounted.get(box)?.());
    }
  });
})();
