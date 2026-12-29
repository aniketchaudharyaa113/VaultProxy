(() => {
"use strict";

const ns = (window.VaultProxyConsole = window.VaultProxyConsole || {});

const VALID_TABS = new Set([
  "vision",
  "live",
  "compare",
  "gemma",
  "failure",
  "streaming",
  "benchmark",
]);

const TAB_TITLES = {
  vision: "Antardhan Vision",
  live: "Live Text Proxy",
  compare: "Cloud Leak Compare",
  gemma: "Gemma SLM Layer",
  failure: "Fail-Closed Safety",
  streaming: "SSE Stream Trace",
  benchmark: "Benchmark Suite",
};

function generateDynamicAadhaar() {
  const dTable = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
  ];
  const pTable = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
  ];
  const invTable = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];
  const prefix = "36759834120";
  let c = 0;
  const rev = prefix.split("").reverse();
  for (let i = 0; i < rev.length; i += 1) {
    c = dTable[c][pTable[(i + 1) % 8][Number(rev[i])]];
  }
  return prefix + String(invTable[c]);
}

const TEXT_PRESETS = {
  loan: () =>
    `Hello, I am applying for a personal loan. My name is Sample Customer, Aadhaar is ${generateDynamicAadhaar()}, PAN is ABCPB1234F, IFSC SBIN0001234, and mobile is 9876543210. Pay fee to sample@oksbi.`,
  hinglish: () =>
    `Bhai friend ko bolo 9876543210 pe call kare. Uska PAN number XYZPH9876K and Aadhaar ${generateDynamicAadhaar()} verify karna hai.`,
  devops: () =>
    `[ERROR] Deploy check failed! Sample AWS key AKIAIOSFODNN7EXAMPLE leaked in log. GitHub PAT: github_pat_11AAAAAAA0123456789012_abcdefghijklmnopqrstuvwxyz. Contact: devsec@example.com`,
  negatives: () =>
    `Order ID 123456789012 processed. Invalid checksum 367598341209 and invalid PAN ABCXX1234F must not trigger. Product code SBIN1001234 is not IFSC.`,
  bengali: () =>
    `আমার আধার নম্বর ৩৬৭৫৯৮৩৪১২০৩ এবং মোবাইল ৯৮৭৬৫৪৩২১০।`,
};

function el(tag, className = "", text = "") {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== "") node.textContent = text;
  return node;
}

function renderTokenNodes(targetEl, rawText) {
  targetEl.textContent = "";
  const str = typeof rawText === "string" ? rawText : JSON.stringify(rawText, null, 2);
  const tokenRe = /(\[[A-Z_]+_\d+\])/g;
  let last = 0;
  let m;
  while ((m = tokenRe.exec(str)) !== null) {
    if (m.index > last) {
      targetEl.appendChild(document.createTextNode(str.slice(last, m.index)));
    }
    targetEl.appendChild(el("span", "token-pill", m[1]));
    last = tokenRe.lastIndex;
  }
  if (last < str.length) {
    targetEl.appendChild(document.createTextNode(str.slice(last)));
  }
}

function announce(msg, { assertive = false } = {}) {
  const regionId = assertive ? "alertAnnouncer" : "liveAnnouncer";
  const region = document.getElementById(regionId);
  if (region) {
    region.textContent = region.textContent === msg ? `${msg}\u00a0` : msg;
  }
}

function setBannerError(node, msg) {
  if (!node) return;
  if (!msg) {
    node.hidden = true;
    node.textContent = "";
    return;
  }
  node.textContent = "⚠️ " + msg;
  node.hidden = false;
}

function createEmptyRow(colSpan, text) {
  const tr = el("tr");
  const td = el("td", "empty-cell", text);
  td.colSpan = colSpan;
  tr.appendChild(td);
  return tr;
}

const _lastStatusMsg = new WeakMap();

function setLoading(container, statusEl, isLoading, message = "Loading…") {
  if (container) {
    container.setAttribute("aria-busy", String(isLoading));
    if (isLoading) {
      container.setAttribute("inert", "");
      container.setAttribute("aria-hidden", "true");
    } else {
      container.removeAttribute("inert");
      container.removeAttribute("aria-hidden");
    }
  }
  if (!statusEl) return;
  if (isLoading) {
    const prev = _lastStatusMsg.get(statusEl) || "";
    const next = message === prev ? `${message}\u00a0` : message;
    _lastStatusMsg.set(statusEl, next);
    statusEl.textContent = next;
  } else {
    statusEl.textContent = "";
  }
}

const _activeToasts = [];
let _lastFocusedBeforeToast = null;

function _reflowToasts() {
  let offset = 0;
  for (let i = _activeToasts.length - 1; i >= 0; i -= 1) {
    const toast = _activeToasts[i];
    toast.style.setProperty("--toast-offset", `${offset}px`);
    offset += toast.offsetHeight + 10;
  }
}

function showToast(message, kind = "info", { persist = false } = {}) {
  const region = document.getElementById("toastRegion");
  if (!region) {
    announce(message, { assertive: kind === "danger" });
    return;
  }

  const toast = el("div", `toast-item toast-${kind}`);
  toast.setAttribute("role", "status");
  if (Object.hasOwn(HTMLElement.prototype, "popover")) {
    toast.setAttribute("popover", "manual");
  }

  const textSpan = el("span", "", message);
  const closeBtn = el("button", "toast-close", "×");
  closeBtn.type = "button";
  closeBtn.setAttribute("aria-label", "Dismiss notification");

  let timerId = null;

  function dismiss(manual = false) {
    if (timerId !== null) {
      clearTimeout(timerId);
      timerId = null;
    }
    const idx = _activeToasts.indexOf(toast);
    const hadFocus = toast.contains(document.activeElement);
    if (idx !== -1) _activeToasts.splice(idx, 1);

    try {
      if (toast.matches && toast.matches(":popover-open")) {
        toast.hidePopover();
      }
    } catch (_) {
      // Ignore if popover API is unavailable in this browser.
    }
    toast.remove();
    _reflowToasts();

    if (manual && hadFocus) {
      const nextToast = _activeToasts[_activeToasts.length - 1];
      if (nextToast) {
        const nextBtn = nextToast.querySelector(".toast-close");
        if (nextBtn) nextBtn.focus();
      } else if (_lastFocusedBeforeToast && typeof _lastFocusedBeforeToast.focus === "function") {
        _lastFocusedBeforeToast.focus();
      }
    }
  }

  function scheduleAutoDismiss() {
    if (persist || kind === "danger") return;
    if (timerId !== null) clearTimeout(timerId);
    timerId = setTimeout(() => {
      if (toast.contains(document.activeElement)) {
        scheduleAutoDismiss();
        return;
      }
      dismiss(false);
    }, 4500);
  }

  closeBtn.addEventListener("focus", () => {
    if (!_lastFocusedBeforeToast && document.activeElement) {
      _lastFocusedBeforeToast = document.activeElement;
    }
    if (timerId !== null) {
      clearTimeout(timerId);
      timerId = null;
    }
  });
  closeBtn.addEventListener("blur", scheduleAutoDismiss);
  closeBtn.addEventListener("click", () => dismiss(true));

  toast.append(textSpan, closeBtn);
  region.appendChild(toast);
  _activeToasts.push(toast);

  if (Object.hasOwn(HTMLElement.prototype, "popover")) {
    try {
      toast.showPopover();
    } catch (_) {
      toast.classList.add("is-open");
    }
  } else {
    toast.classList.add("is-open");
  }
  _reflowToasts();

  if (typeof document.ariaNotify === "function") {
    document.ariaNotify(message);
  } else {
    announce(message, { assertive: kind === "danger" });
  }
  scheduleAutoDismiss();
}

function formatHttpRecoveryHint(status) {
  if (status === 404) return "Ensure DEMO_MODE=true and restart VaultProxy.";
  if (status === 413) return "Try a smaller image or text payload.";
  if (status === 503) return "Upstream or fail-closed check stopped the request.";
  if (status === 429) return "Wait a moment and retry.";
  return "";
}

function getDemoAuthHeaders(existing = {}) {
  const headers = { ...existing };
  try {
    const token = sessionStorage.getItem("vp-demo-token");
    if (token && !headers.Authorization && !headers.authorization) {
      headers.Authorization = `Bearer ${token}`;
    }
  } catch (_) {}
  return headers;
}

async function demoFetch(url, options = {}) {
  const merged = { ...options, headers: getDemoAuthHeaders(options.headers || {}) };
  let res = await fetch(url, merged);
  if (res.status === 401 && typeof window.prompt === "function") {
    const entered = window.prompt("VAULT_AUTH_TOKEN is required for Demo API routes. Enter token:");
    if (entered && entered.trim()) {
      try {
        sessionStorage.setItem("vp-demo-token", entered.trim());
      } catch (_) {}
      res = await fetch(url, {
        ...options,
        headers: { ...(options.headers || {}), Authorization: `Bearer ${entered.trim()}` },
      });
    }
  }
  return res;
}

async function fetchJson(url, options = {}) {
  const res = await demoFetch(url, options);
  let data = null;
  try {
    data = await res.json();
  } catch (_) {
    data = { detail: res.statusText || "Non-JSON response from server." };
  }
  if (!res.ok) {
    const rawMsg =
      (data && data.detail) ||
      (data && data.error && data.error.message) ||
      res.statusText ||
      "Request failed.";
    const hint = formatHttpRecoveryHint(res.status);
    const fullMsg = hint ? `HTTP ${res.status}: ${rawMsg} (${hint})` : `HTTP ${res.status}: ${rawMsg}`;
    const err = new Error(fullMsg);
    err.status = res.status;
    err.payload = data;
    throw err;
  }
  return { res, data };
}

const THEME_SCHEMES = {
  system: "light dark",
  light: "light",
  dark: "dark",
  "light-green": "light",
  "light-pink": "light",
  "light-lavender": "light",
  "light-peach": "light",
  "light-sky": "light",
  "light-sage": "light",
  "dark-forest": "dark",
  "dark-plum": "dark",
  "dark-midnight": "dark",
  "dark-espresso": "dark",
};

function initThemeControl() {
  const select = document.getElementById("themeSelect");
  const meta = document.querySelector('meta[name="color-scheme"]');
  const root = document.documentElement;

  function applyTheme(themeId) {
    const mode = Object.hasOwn(THEME_SCHEMES, themeId) ? themeId : "system";
    const scheme = THEME_SCHEMES[mode];
    select.value = mode;
    meta.content = scheme;
    if (mode === "system" || mode === "light" || mode === "dark") {
      delete root.dataset.theme;
    } else {
      root.dataset.theme = mode;
    }
    return { mode, scheme };
  }

  function syncSelectFromStorage() {
    let savedTheme = null;
    let savedScheme = null;
    try {
      savedTheme = localStorage.getItem("vp-theme");
      savedScheme = localStorage.getItem("vp-color-scheme");
    } catch (_) {}
    const candidate =
      savedTheme ||
      (savedScheme === "light" || savedScheme === "dark" ? savedScheme : "system");
    applyTheme(candidate);
  }

  select.addEventListener("change", () => {
    const { mode, scheme } = applyTheme(select.value);
    try {
      if (mode === "system") {
        localStorage.removeItem("vp-theme");
        localStorage.removeItem("vp-color-scheme");
      } else {
        localStorage.setItem("vp-theme", mode);
        localStorage.setItem("vp-color-scheme", scheme);
      }
    } catch (_) {}
  });

  window.addEventListener("storage", (event) => {
    if (event.key === "vp-theme" || event.key === "vp-color-scheme") {
      syncSelectFromStorage();
    }
  });

  syncSelectFromStorage();
}

Object.assign(ns, {
  VALID_TABS,
  TAB_TITLES,
  TEXT_PRESETS,
  el,
  renderTokenNodes,
  announce,
  setBannerError,
  createEmptyRow,
  setLoading,
  showToast,
  formatHttpRecoveryHint,
  getDemoAuthHeaders,
  demoFetch,
  fetchJson,
  initThemeControl,
});
})();
