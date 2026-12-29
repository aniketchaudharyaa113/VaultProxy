(() => {
"use strict";

const ns = (window.VaultProxyConsole = window.VaultProxyConsole || {});

// English catalog only until a native speaker reviews additional languages.
const CATALOGS = {
  en: {
    "skip.workbench": "Skip to workbench",
    "brand.tagline": "Local-First PII, Secret & Antardhan Vision Redaction Proxy",
    "nav.title": "Masking Studios",
    "nav.vision": "Antardhan Vision",
    "nav.live": "Live Text Proxy",
    "nav.compare": "Cloud Leak Compare",
    "nav.gemma": "Gemma SLM Layer",
    "nav.failure": "Fail-Closed Safety",
    "nav.streaming": "SSE Stream Trace",
    "nav.benchmark": "Benchmark Suite",
    "theme.label": "Theme",
    "status.vision.checking": "Vision: Checking…",
    "status.vision.on": "Vision: ON ({backend})",
    "status.vision.policy": "Vision: Policy Controlled",
    "status.gemma.checking": "Gemma SLM: Checking…",
    "status.gemma.ready": "Gemma SLM: {model} (Ready)",
    "status.gemma.offline": "Gemma SLM: {model} (Offline)",
    "status.strict": "Strict: {state}",
    "status.upstream": "Upstream: {host}",
    "status.refreshed": "Runtime status refreshed.",
    "status.refresh_failed": "Status refresh failed: {error}",
    "status.unreachable": "Unable to reach /demo/status — {error}",
    "unit.bytes": "{count} bytes",
    "unit.ms": "{count} ms",
  },
};

const RTL_LOCALES = new Set(["ar", "fa", "he", "ur"]);

function getActiveLocale() {
  const htmlLang = (document.documentElement.lang || "en").split("-")[0].toLowerCase();
  return Object.hasOwn(CATALOGS, htmlLang) ? htmlLang : "en";
}

function t(key, vars = {}) {
  const locale = getActiveLocale();
  const table = CATALOGS[locale] || CATALOGS.en;
  const fallback = CATALOGS.en[key] ?? key;
  let template = Object.hasOwn(table, key) ? table[key] : fallback;
  for (const [k, v] of Object.entries(vars)) {
    template = template.replaceAll(`{${k}}`, String(v));
  }
  return template;
}

function formatNumber(value, locale = navigator.language || "en") {
  try {
    return new Intl.NumberFormat(locale).format(Number(value));
  } catch (_) {
    return String(value);
  }
}

function formatMs(value, locale = navigator.language || "en") {
  return t("unit.ms", { count: formatNumber(value, locale) });
}

function formatDate(value, locale = navigator.language || "en") {
  const date = value instanceof Date ? value : new Date(value);
  try {
    return new Intl.DateTimeFormat(locale, {
      dateStyle: "medium",
      timeStyle: "short",
    }).format(date);
  } catch (_) {
    return date.toISOString();
  }
}

function setDirection(locale = getActiveLocale()) {
  const base = String(locale || "en").split("-")[0].toLowerCase();
  const dir = RTL_LOCALES.has(base) ? "rtl" : "ltr";
  document.documentElement.dir = dir;
  return dir;
}

function applyI18n(root = document) {
  root.querySelectorAll("[data-i18n]").forEach((node) => {
    const key = node.getAttribute("data-i18n");
    if (key) {
      node.textContent = t(key);
    }
  });
}

Object.assign(ns, {
  I18N_CATALOGS: CATALOGS,
  RTL_LOCALES,
  getActiveLocale,
  t,
  formatNumber,
  formatMs,
  formatDate,
  setDirection,
  applyI18n,
});
})();
