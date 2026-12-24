(() => {
"use strict";

const VALID_TABS = new Set([
  "vision",
  "live",
  "compare",
  "gemma",
  "failure",
  "streaming",
  "benchmark",
]);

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

/* -------------------------------------------------------------------------- */
/* Theme Switcher (Default / Light / Dark palettes synced with color-scheme)  */
/* -------------------------------------------------------------------------- */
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

/* -------------------------------------------------------------------------- */
/* Navigation & Runtime Telemetry                                             */
/* -------------------------------------------------------------------------- */
const state = {
  activeTab: "vision",
  visionDataUri: "",
  visionFileName: "",
  visionFileBytes: 0,
  visionIsPdf: false,
  visionRestoredText: "",
  analyzeTimer: null,
};

const TAB_TITLES = {
  vision: "Antardhan Vision",
  live: "Live Text Proxy",
  compare: "Cloud Leak Compare",
  gemma: "Gemma SLM Layer",
  failure: "Fail-Closed Safety",
  streaming: "SSE Stream Trace",
  benchmark: "Benchmark Suite",
};

function setMobileNavOpen(open) {
  const toggle = document.getElementById("mobileNavToggle");
  const groups = document.getElementById("primaryNavGroups");
  const label = document.getElementById("mobileNavLabel");
  if (!toggle || !groups) return;
  toggle.setAttribute("aria-expanded", String(open));
  groups.setAttribute("data-open", String(open));
  if (label) label.textContent = open ? "▴" : "▾";
}

function switchTab(tabId, { pushUrl = true } = {}) {
  const resolved = VALID_TABS.has(tabId) ? tabId : "vision";
  state.activeTab = resolved;

  document.querySelectorAll(".nav-btn").forEach((btn) => {
    const isActive = btn.dataset.tab === resolved;
    if (isActive) {
      btn.setAttribute("aria-current", "page");
    } else {
      btn.removeAttribute("aria-current");
    }
  });

  document.querySelectorAll(".workspace-view").forEach((panel) => {
    panel.hidden = panel.id !== `panel-${resolved}`;
  });

  document.title = `${TAB_TITLES[resolved] || "Workbench"} — VaultProxy`;
  setMobileNavOpen(false);

  if (pushUrl) {
    const url = new URL(window.location.href);
    url.searchParams.set("tab", resolved);
    window.history.replaceState(null, "", url.pathname + url.search);
  }

  if (resolved === "benchmark") {
    loadBenchmarks();
  }
}

async function refreshStatus({ manual = false } = {}) {
  const banner = document.getElementById("statusErrorBanner");
  const bannerText = document.getElementById("statusErrorText");
  try {
    const { data: s } = await fetchJson("/demo/status");
    if (banner) banner.hidden = true;
    if (bannerText) bannerText.textContent = "";

    const vChip = document.getElementById("chipVision");
    const vText = document.getElementById("chipVisionText");
    vChip.className = "telemetry-chip " + (s.vision_enabled ? "is-ok" : "");
    vText.textContent = s.vision_enabled
      ? `Vision: ON (${s.vision_ocr_backend})`
      : "Vision: Policy Controlled";

    const gChip = document.getElementById("chipGemma");
    const gText = document.getElementById("chipGemmaText");
    gChip.className = "telemetry-chip " + (s.reachable ? "is-ok" : "is-warn");
    gText.textContent = `Gemma SLM: ${s.model_name} ${s.reachable ? "(Ready)" : "(Offline)"}`;

    document.getElementById("chipStrictText").textContent =
      `Strict: ${s.strict_mode ? "ON" : "OFF"}`;
    document.getElementById("chipUpstreamText").textContent =
      `Upstream: ${s.upstream_host}`;

    const simBadge = document.getElementById("simStatusBadge");
    if (simBadge) {
      simBadge.className = `status-tag ${s.simulated_gemma_down ? "tag-danger" : "tag-ok"}`;
      simBadge.textContent = s.simulated_gemma_down
        ? "Status: ⚠️ Simulated Timeout"
        : "Status: ✓ Normal";
    }

    const gemmaNote = document.getElementById("gemmaStatusNote");
    if (gemmaNote) {
      gemmaNote.className = `status-callout margin-bottom ${s.reachable ? "callout-ok" : ""}`;
      if (s.simulated_gemma_down) {
        gemmaNote.textContent = "⚠️ Simulated Gemma timeout is currently active — Hybrid evaluation will report timeout fallback.";
      } else if (s.reachable) {
        gemmaNote.textContent = `✓ Gemma SLM ready (${s.gemma_backend}: ${s.model_name}). Hybrid engine adds contextual PII spans beyond regex rules.`;
      } else {
        gemmaNote.textContent = `ℹ️ Gemma SLM backend is '${s.gemma_backend}' (not running locally). Hybrid evaluation runs rules + reports SLM status='Not assessed'.`;
      }
    }
    if (manual) {
      showToast("Runtime status refreshed.", "ok");
    }
  } catch (err) {
    if (banner && bannerText) {
      bannerText.textContent = `⚠️ Unable to reach /demo/status — ${err.message}`;
      banner.hidden = false;
    }
    if (manual) {
      showToast(`Status refresh failed: ${err.message}`, "danger");
    }
  }
}

/* -------------------------------------------------------------------------- */
/* Workspace 1: Antardhan Vision (Image Upload + QR/Injection + Verify)        */
/* -------------------------------------------------------------------------- */
function initVisionWorkspace() {
  const dropzone = document.getElementById("visionDropzone");
  const dropTitle = document.getElementById("dropzoneTitle");
  const fileInput = document.getElementById("visionFileInput");
  const fileBar = document.getElementById("visionFileBar");
  const fileMeta = document.getElementById("visionFileMeta");
  const clearBtn = document.getElementById("visionClearBtn");
  const form = document.getElementById("visionForm");
  const submitBtn = document.getElementById("visionSubmitBtn");
  const submitLabel = document.getElementById("visionSubmitLabel");
  const errorAlert = document.getElementById("visionErrorAlert");

  const origEmpty = document.getElementById("vOrigEmpty");
  const origFigure = document.getElementById("vOrigFigure");
  const origImg = document.getElementById("vOrigImg");
  const origCaption = document.getElementById("vOrigCaption");
  const pdfInputNote = document.getElementById("vPdfInputNote");
  const entitiesWrap = document.getElementById("vEntitiesWrap");
  const entitiesCount = document.getElementById("vEntitiesCount");
  const entitiesList = document.getElementById("vEntitiesList");
  const ocrSummary = document.getElementById("vOcrSummary");
  const ocrCode = document.getElementById("vOcrCode");

  const maskedEmpty = document.getElementById("vMaskedEmpty");
  const degradedBanner = document.getElementById("vDegradedBanner");
  const maskedFigure = document.getElementById("vMaskedFigure");
  const maskedImg = document.getElementById("vMaskedImg");
  const maskedCaption = document.getElementById("vMaskedCaption");
  const pdfPagesWrap = document.getElementById("vPdfPagesWrap");
  const cloudTag = document.getElementById("vCloudTag");
  const upstreamWrap = document.getElementById("vUpstreamReplyWrap");
  const upstreamCode = document.getElementById("vUpstreamCode");
  const downloadMaskedBtn = document.getElementById("vDownloadMaskedBtn");
  const downloadMaskedPdfBtn = document.getElementById("vDownloadMaskedPdfBtn");

  const restoredCode = document.getElementById("vRestoredCode");
  const copyRestoredBtn = document.getElementById("vCopyRestoredBtn");
  const auditWrap = document.getElementById("vAuditWrap");
  const verifyCallout = document.getElementById("vVerifyCallout");
  const qrCallout = document.getElementById("vQrCallout");
  const injCallout = document.getElementById("vInjCallout");
  const receiptCode = document.getElementById("vReceiptCode");

  function setImage(dataUri, name, bytes, isPdf = false) {
    state.visionDataUri = dataUri;
    state.visionFileName = name;
    state.visionFileBytes = bytes;
    state.visionIsPdf = isPdf;
    state.visionRestoredText = "";

    setBannerError(errorAlert, "");
    origEmpty.hidden = true;
    if (isPdf) {
      origFigure.hidden = true;
      origImg.removeAttribute("src");
      pdfInputNote.className = "status-callout";
      pdfInputNote.textContent = `📄 PDF ready: ${name} (${bytes.toLocaleString()} bytes) — text layers and scanned pages will be inspected locally.`;
      pdfInputNote.hidden = false;
    } else {
      pdfInputNote.hidden = true;
      pdfInputNote.textContent = "";
      origImg.src = dataUri;
      origImg.alt = `Uploaded local image: ${name}`;
      origCaption.textContent = `Local input (${name})`;
      origFigure.hidden = false;
    }

    dropTitle.textContent = "Replace image or PDF (click, drop, or press Ctrl+V for an image)";
    fileMeta.textContent = `Selected: ${name} (${bytes.toLocaleString()} bytes)`;
    fileBar.hidden = false;

    entitiesWrap.hidden = true;
    maskedEmpty.hidden = false;
    maskedFigure.hidden = true;
    pdfPagesWrap.hidden = true;
    pdfPagesWrap.textContent = "";
    degradedBanner.hidden = true;
    upstreamWrap.hidden = true;
    downloadMaskedBtn.hidden = true;
    downloadMaskedPdfBtn.hidden = true;
    auditWrap.hidden = true;
    copyRestoredBtn.hidden = true;
    restoredCode.textContent = 'Ready — click "Scan & Mask Image".';
    announce(`Loaded ${isPdf ? "PDF" : "image"} ${name}, ${bytes} bytes.`);
  }

  function loadFileBlob(blob, fallbackName) {
    if (!blob) return;
    const name = blob.name || fallbackName || "uploaded-image.png";
    const isPdf = blob.type === "application/pdf" || /\.pdf$/i.test(name);
    if (
      !isPdf &&
      blob.type &&
      !blob.type.startsWith("image/") &&
      !/\.(png|jpe?g|webp|bmp|gif)$/i.test(name)
    ) {
      setBannerError(
        errorAlert,
        "Unsupported file format. Choose PNG, JPEG, WebP, BMP, or PDF.",
      );
      return;
    }
    const reader = new FileReader();
    reader.onload = () => setImage(String(reader.result || ""), name, blob.size || 0, isPdf);
    reader.onerror = () => setBannerError(errorAlert, "Could not read file in browser.");
    reader.readAsDataURL(blob);
  }

  async function fetchSamples() {
    try {
      const { data } = await fetchJson("/demo/vision-samples");
      const row = document.getElementById("visionSampleButtons");
      row.textContent = "";
      for (const sample of data.samples || []) {
        const btn = el("button", "preset-btn", `📄 ${sample.label}`);
        btn.type = "button";
        btn.addEventListener("click", async () => {
          setBannerError(errorAlert, "");
          try {
            const imgRes = await demoFetch(sample.url);
            if (!imgRes.ok) {
              setBannerError(errorAlert, `Sample load failed (HTTP ${imgRes.status}).`);
              return;
            }
            const blob = await imgRes.blob();
            row.querySelectorAll(".preset-btn").forEach((b) => b.classList.remove("active"));
            btn.classList.add("active");
            loadFileBlob(blob, sample.filename);
          } catch (err) {
            setBannerError(errorAlert, `Failed loading sample: ${err.message}`);
          }
        });
        row.appendChild(btn);
      }
    } catch (err) {
      setBannerError(errorAlert, `Could not load synthetic sample list — ${err.message}`);
    }
  }

  fileInput.addEventListener("change", (event) => {
    const f = event.target.files && event.target.files[0];
    if (f) loadFileBlob(f, f.name);
    event.target.value = "";
  });

  dropzone.addEventListener("dragover", (event) => {
    event.preventDefault();
    dropzone.classList.add("is-dragging");
  });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("is-dragging"));
  dropzone.addEventListener("drop", (event) => {
    event.preventDefault();
    dropzone.classList.remove("is-dragging");
    const f = event.dataTransfer && event.dataTransfer.files && event.dataTransfer.files[0];
    if (f) loadFileBlob(f, f.name);
  });

  window.addEventListener("paste", (event) => {
    if (state.activeTab !== "vision") return;
    const items = event.clipboardData && event.clipboardData.items;
    if (!items) return;
    for (let i = 0; i < items.length; i += 1) {
      if (items[i].type && items[i].type.startsWith("image/")) {
        const file = items[i].getAsFile();
        if (file) {
          event.preventDefault();
          loadFileBlob(file, "pasted-image.png");
          break;
        }
      }
    }
  });

  clearBtn.addEventListener("click", () => {
    state.visionDataUri = "";
    state.visionFileName = "";
    state.visionFileBytes = 0;
    state.visionIsPdf = false;
    state.visionRestoredText = "";
    fileInput.value = "";
    origFigure.hidden = true;
    pdfInputNote.hidden = true;
    pdfInputNote.textContent = "";
    origEmpty.hidden = false;
    fileBar.hidden = true;
    dropTitle.textContent =
      "Drop an image or PDF here, click to browse files, or press Ctrl+V to paste an image";
    entitiesWrap.hidden = true;
    maskedEmpty.hidden = false;
    maskedFigure.hidden = true;
    pdfPagesWrap.hidden = true;
    pdfPagesWrap.textContent = "";
    degradedBanner.hidden = true;
    upstreamWrap.hidden = true;
    downloadMaskedBtn.hidden = true;
    downloadMaskedPdfBtn.hidden = true;
    auditWrap.hidden = true;
    copyRestoredBtn.hidden = true;
    restoredCode.textContent = "Awaiting scan…";
    document
      .querySelectorAll("#visionSampleButtons .preset-btn")
      .forEach((b) => b.classList.remove("active"));
    setBannerError(errorAlert, "");
    announce("Cleared selected image.");
  });

  copyRestoredBtn.addEventListener("click", async () => {
    if (!state.visionRestoredText) return;
    try {
      await navigator.clipboard.writeText(state.visionRestoredText);
      copyRestoredBtn.textContent = "✓ Copied";
      showToast("Restored reply copied to clipboard.", "ok");
      setTimeout(() => {
        copyRestoredBtn.textContent = "Copy Reply";
      }, 1500);
    } catch (err) {
      showToast(`Clipboard copy unavailable (${err.name || "Error"}). Select the reply box and copy manually.`, "warn");
    }
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!state.visionDataUri) {
      setBannerError(
        errorAlert,
        "Select, drop, paste, or load a synthetic SAMPLE image first.",
      );
      fileInput.focus();
      return;
    }

    const resultsGrid = document.getElementById("visionResultsGrid");
    const loadingStatus = document.getElementById("visionLoadingStatus");
    submitBtn.disabled = true;
    submitLabel.textContent = "Masking Locally…";
    setBannerError(errorAlert, "");
    setLoading(resultsGrid, loadingStatus, true, "Scanning and masking image locally.");

    try {
      const { data } = await fetchJson("/demo/vision-run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          image_data_uri: state.visionDataUri,
          prompt: document.getElementById("visionPromptInput").value,
          proxy: document.getElementById("vSwProxy").checked,
          vision_enabled: document.getElementById("vSwMask").checked,
          self_verify: document.getElementById("vSwVerify").checked,
          qr_scan: document.getElementById("vSwQr").checked,
          redact_qr: document.getElementById("vSwQr").checked,
          qr_policy: document.getElementById("vQrPolicy").value,
          strict: document.getElementById("vSwStrict").checked,
        }),
      });

      // Panel 1: Entities + OCR lines (or PDF entity counts)
      const ents = data.entities || [];
      const isPdfResult = data.content_kind === "pdf" && Array.isArray(data.pdf_pages);
      const pdfCounts =
        (data.receipt && data.receipt.vision && data.receipt.vision.masked_entities) || {};
      const pdfCountEntries = Object.entries(pdfCounts);
      entitiesList.textContent = "";
      if (isPdfResult) {
        const total = pdfCountEntries.reduce((acc, [, n]) => acc + Number(n || 0), 0);
        entitiesCount.textContent = `Masked PDF Entities (${total})`;
        if (pdfCountEntries.length === 0) {
          entitiesList.appendChild(
            el("li", "entity-row", "No structured sensitive entities detected."),
          );
        } else {
          for (const [etype, count] of pdfCountEntries) {
            const item = el("li", "entity-row");
            item.append(el("strong", "", etype), el("span", "", `count=${count}`));
            entitiesList.appendChild(item);
          }
        }
      } else {
        entitiesCount.textContent = `Masked Entities (${ents.length})`;
        if (ents.length === 0) {
          entitiesList.appendChild(
            el("li", "entity-row", "No structured sensitive entities detected."),
          );
        } else {
          for (const ent of ents) {
            const item = el("li", "entity-row");
            const left = el("span");
            left.appendChild(el("strong", "", ent.token));
            left.appendChild(document.createTextNode(` (${ent.type})`));
            const right = el("span", "", `bbox=(${ent.bbox.join(", ")})`);
            item.append(left, right);
            entitiesList.appendChild(item);
          }
        }
      }
      const lines = data.ocr_lines || [];
      ocrSummary.textContent = isPdfResult
        ? `PDF Pages Processed (${data.pdf_pages.length})`
        : `OCR Extracted Lines (${lines.length})`;
      ocrCode.textContent = isPdfResult
        ? data.pdf_pages
            .map((p) => `Page ${p.page}: ${p.mode === "text" ? "masked text layer" : "redacted scanned PNG"}`)
            .join("\n")
        : lines.length
          ? lines
              .map((l, i) => `[${i + 1}] (${l.confidence.toFixed(2)}) ${l.text}`)
              .join("\n")
          : "(no text extracted)";
      entitiesWrap.hidden = false;

      // Panel 2: Masked image (or per-page PDF output) & raw upstream response
      maskedEmpty.hidden = true;
      const isDegraded = Boolean(data.receipt && data.receipt.degraded);
      degradedBanner.hidden = !isDegraded;
      pdfPagesWrap.textContent = "";
      if (isPdfResult && data.pdf_pages.length > 0) {
        maskedFigure.hidden = true;
        downloadMaskedBtn.hidden = true;
        if (data.masked_pdf_data_uri) {
          downloadMaskedPdfBtn.href = data.masked_pdf_data_uri;
          downloadMaskedPdfBtn.download = `${(state.visionFileName || "document").replace(/\.[^.]+$/, "")}_redacted.pdf`;
          downloadMaskedPdfBtn.textContent = `Download Redacted PDF (${Math.max(1, Math.round(Number(data.masked_pdf_bytes || 0) / 1024))} KB)`;
          downloadMaskedPdfBtn.hidden = false;
        } else {
          downloadMaskedPdfBtn.hidden = true;
        }
        for (const p of data.pdf_pages) {
          const card = el("div", "pdf-page-card");
          const heading = el(
            "p",
            "field-label",
            p.mode === "text"
              ? `Page ${p.page} — Redacted Visual Preview`
              : `Page ${p.page} — Scanned Page (Redacted PNG)`,
          );
          card.appendChild(heading);
          if (p.image_data_uri) {
            const fig = el("figure", "media-frame");
            const img = document.createElement("img");
            img.src = p.image_data_uri;
            img.alt = `Redacted PDF page ${p.page}`;
            const cap = el(
              "figcaption",
              "",
              `Redacted PNG (${Number(p.bytes || 0).toLocaleString()} bytes)`,
            );
            fig.append(img, cap);
            card.appendChild(fig);
          }
          if (p.mode === "text") {
            const details = document.createElement("details");
            details.className = "disclosure-box";
            const summary = el("summary", "", `Page ${p.page} Masked Text Layer`);
            const pre = el("pre", "code-box");
            const code = el("code", "", p.masked_text || "");
            pre.appendChild(code);
            details.append(summary, pre);
            card.appendChild(details);
          }
          pdfPagesWrap.appendChild(card);
        }
        pdfPagesWrap.hidden = false;
      } else if (!isDegraded && data.masked_image_data_uri) {
        pdfPagesWrap.hidden = true;
        downloadMaskedPdfBtn.hidden = true;
        maskedImg.src = data.masked_image_data_uri;
        maskedImg.alt = data.proxy_used
          ? "Redacted PNG sent upstream with opaque token boxes"
          : "Unmasked image transmitted without protection";
        maskedCaption.textContent = data.proxy_used
          ? `Redacted PNG sent upstream (${data.masked_image_bytes.toLocaleString()} bytes)`
          : "⚠️ Protection bypassed — raw unmasked image transmitted!";
        maskedFigure.hidden = false;
        downloadMaskedBtn.href = data.masked_image_data_uri;
        downloadMaskedBtn.download = `${(state.visionFileName || "image").replace(/\.[^.]+$/, "")}_masked.png`;
        downloadMaskedBtn.hidden = !data.proxy_used;
      } else {
        pdfPagesWrap.hidden = true;
        maskedFigure.hidden = true;
        downloadMaskedBtn.hidden = true;
      }

      cloudTag.className = `status-tag ${data.proxy_used ? "tag-warn" : "tag-danger"}`;
      cloudTag.textContent = data.proxy_used ? "Upstream LLM" : "Unprotected Leak";
      renderTokenNodes(upstreamCode, data.upstream_raw_reply || "(empty reply)");
      upstreamWrap.hidden = false;

      // Panel 3: Restored output + security telemetry
      state.visionRestoredText = data.restored_reply || "";
      restoredCode.textContent = state.visionRestoredText || "(empty reply)";
      copyRestoredBtn.hidden = !state.visionRestoredText;

      const v = (data.receipt && data.receipt.vision) || {};
      const leakPct = ((v.residual_leak_rate || 0) * 100).toFixed(2);
      const hasLeak = (v.residual_leak_rate || 0) > 0;
      if (!data.proxy_used) {
        verifyCallout.className = "status-callout callout-warn";
        verifyCallout.textContent = "⚠️ Unprotected bypass — image sent raw without redaction or self-verification.";
      } else if (isDegraded) {
        verifyCallout.className = "status-callout callout-warn";
        verifyCallout.textContent = "⚠️ Self-Attack Re-OCR: Skipped (failed image safely omitted before upstream).";
      } else if (data.self_verify_enabled === false) {
        verifyCallout.className = "status-callout";
        verifyCallout.textContent = "Self-Attack Re-OCR: Disabled by toggle.";
      } else if ((v.total_masked || 0) === 0) {
        verifyCallout.className = "status-callout callout-ok";
        verifyCallout.textContent = "✓ Self-Attack Re-OCR: No entities required masking (0/0 recovered).";
      } else {
        verifyCallout.className = `status-callout ${hasLeak ? "callout-warn" : "callout-ok"}`;
        verifyCallout.textContent =
          `${hasLeak ? "⚠️" : "✓"} Self-Attack Re-OCR Check (detected items only): ${leakPct}% ` +
          `(${v.recovered || 0}/${v.total_masked || 0} recovered)`;
      }

      const qrFlags = v.qr_flags || [];
      const qrMaskedCount = (v.masked_entities && v.masked_entities.QR) || 0;
      if (data.qr_scan_enabled === false && qrFlags.length === 0) {
        qrCallout.className = "status-callout";
        qrCallout.textContent = "QR Code Restrict: Disabled by toggle";
      } else {
        qrCallout.className = `status-callout ${
          qrFlags.some((q) => q.suspicious)
            ? "callout-warn"
            : qrMaskedCount > 0
              ? "callout-ok"
              : ""
        }`;
        const maskedNote =
          qrMaskedCount > 0
            ? ` — restricted & masked (${qrMaskedCount} QR box${qrMaskedCount === 1 ? "" : "es"})`
            : "";
        qrCallout.textContent =
          qrFlags.length === 0
            ? "QR Code Restrict: None detected"
            : `QR Code Restrict (${qrFlags.length} detected${maskedNote}): ` +
              qrFlags
                .map(
                  (q) =>
                    `${q.suspicious ? "⚠️ Suspicious" : "✓ Clear"} (${q.payload_type}${
                      q.reasons && q.reasons.length ? `: ${q.reasons.join(", ")}` : ""
                    })`,
                )
                .join(" | ");
      }

      const injFlags = v.injection_flags || [];
      injCallout.className = `status-callout ${injFlags.length ? "callout-warn" : ""}`;
      injCallout.textContent =
        injFlags.length === 0
          ? "Prompt-Injection Scan: No known patterns matched"
          : "Prompt-Injection Scan: " +
            injFlags.map((f) => `⚠️ ${f.rule} (severity=${f.severity})`).join(" | ");

      const tm = data.timings_ms || {};
      document.getElementById("vLatOcr").textContent = `${tm.ocr ?? 0} ms`;
      document.getElementById("vLatDm").textContent = `${tm.detect_mask ?? 0} ms`;
      document.getElementById("vLatVer").textContent = `${tm.verify ?? 0} ms`;
      document.getElementById("vLatQi").textContent = `${tm.qr_injection ?? 0} ms`;
      document.getElementById("vLatUp").textContent = `${tm.upstream ?? 0} ms`;
      document.getElementById("vLatTot").textContent = `${tm.total ?? 0} ms`;

      receiptCode.textContent = JSON.stringify(data.receipt, null, 2);
      auditWrap.hidden = false;
      showToast(
        isDegraded
          ? `Vision degraded — image safely omitted (${tm.total ?? 0} ms).`
          : `Vision scan completed in ${tm.total ?? 0} ms.`,
        isDegraded ? "warn" : "ok",
      );
    } catch (err) {
      setBannerError(errorAlert, err.message || "Network error contacting VaultProxy.");
      showToast(err.message || "Vision scan failed.", "danger");
    } finally {
      setLoading(resultsGrid, loadingStatus, false);
      submitBtn.disabled = false;
      submitLabel.textContent = "Scan & Mask Image";
    }
  });

  fetchSamples();
}

/* -------------------------------------------------------------------------- */
/* Workspace 2: Live Text Proxy                                               */
/* -------------------------------------------------------------------------- */
function initTextWorkspace() {
  const promptInput = document.getElementById("tPromptInput");
  const spansBox = document.getElementById("tSpansHighlight");
  const form = document.getElementById("textRunForm");
  const execBtn = document.getElementById("tExecuteBtn");
  const execLabel = document.getElementById("tExecuteLabel");
  const errAlert = document.getElementById("tErrorAlert");
  const cloudCode = document.getElementById("tCloudSawCode");
  const restoredCode = document.getElementById("tRestoredCode");
  const receiptCode = document.getElementById("tReceiptCode");
  const copyTextBtn = document.getElementById("tCopyRestoredBtn");
  let lastRestoredText = "";

  copyTextBtn.addEventListener("click", async () => {
    if (!lastRestoredText) return;
    try {
      await navigator.clipboard.writeText(lastRestoredText);
      copyTextBtn.textContent = "✓ Copied";
      showToast("Restored reply copied to clipboard.", "ok");
      setTimeout(() => {
        copyTextBtn.textContent = "Copy Reply";
      }, 1500);
    } catch (err) {
      showToast(`Clipboard copy unavailable (${err.name || "Error"}).`, "warn");
    }
  });

  function renderSpans(text, spans) {
    spansBox.textContent = "";
    if (!text.trim()) {
      spansBox.textContent = "Type a prompt above to inspect live redaction spans…";
      return;
    }
    if (!spans || spans.length === 0) {
      spansBox.textContent = text;
      return;
    }
    let idx = 0;
    for (const s of spans) {
      if (s.start > idx) {
        spansBox.appendChild(document.createTextNode(text.slice(idx, s.start)));
      }
      const chip = el("span", "span-chip");
      chip.appendChild(document.createTextNode(text.slice(s.start, s.end)));
      chip.appendChild(el("span", "span-src", `${s.type} • ${s.source}`));
      if (s.type === "AADHAAR") {
        chip.appendChild(
          el("span", "span-src", s.checksum_valid ? "✓ Verhoeff" : "✕ Invalid"),
        );
      }
      spansBox.appendChild(chip);
      idx = s.end;
    }
    if (idx < text.length) {
      spansBox.appendChild(document.createTextNode(text.slice(idx)));
    }
  }

  async function analyzeCurrentPrompt() {
    const text = promptInput.value;
    if (!text.trim()) {
      renderSpans(text, []);
      return;
    }
    try {
      const { data } = await fetchJson("/demo/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text,
          use_gemma: document.getElementById("tSwGemma").checked,
        }),
      });
      renderSpans(text, data.spans || []);
      if (errAlert.dataset.source === "analyze") {
        setBannerError(errAlert, "");
        delete errAlert.dataset.source;
      }
    } catch (err) {
      errAlert.dataset.source = "analyze";
      setBannerError(errAlert, `Live span analysis failed — ${err.message}`);
    }
  }

  function scheduleAnalyze() {
    clearTimeout(state.analyzeTimer);
    state.analyzeTimer = setTimeout(analyzeCurrentPrompt, 140);
  }

  document.querySelectorAll("#textPresetButtons .preset-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document
        .querySelectorAll("#textPresetButtons .preset-btn")
        .forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const gen = TEXT_PRESETS[btn.dataset.preset];
      promptInput.value = gen ? gen() : "";
      analyzeCurrentPrompt();
    });
  });

  promptInput.addEventListener("input", scheduleAnalyze);
  document.getElementById("tSwGemma").addEventListener("change", analyzeCurrentPrompt);

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const resultsGrid = document.getElementById("liveResultsGrid");
    const loadingStatus = document.getElementById("liveLoadingStatus");
    execBtn.disabled = true;
    execLabel.textContent = "Processing…";
    setBannerError(errAlert, "");
    delete errAlert.dataset.source;
    setLoading(resultsGrid, loadingStatus, true, "Running live text proxy request.");

    try {
      const { data } = await fetchJson("/demo/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: promptInput.value,
          proxy: document.getElementById("tSwProxy").checked,
          use_gemma: document.getElementById("tSwGemma").checked,
          strict: document.getElementById("tSwStrict").checked,
          stream: document.getElementById("tSwStream").checked,
        }),
      });
      renderTokenNodes(cloudCode, data.cloud_saw || "");
      lastRestoredText = data.restored_reply || "";
      restoredCode.textContent = lastRestoredText || "(empty reply)";
      copyTextBtn.hidden = !lastRestoredText;
      receiptCode.textContent = JSON.stringify(data.receipt || {}, null, 2);

      const tm = data.timings_ms || {};
      document.getElementById("tLatRules").textContent = `${tm.rules ?? 0} ms`;
      document.getElementById("tLatGemma").textContent = `${tm.gemma ?? 0} ms`;
      document.getElementById("tLatUp").textContent = `${tm.upstream ?? 0} ms`;
      document.getElementById("tLatRes").textContent = `${tm.restore ?? 0} ms`;
      const isDegraded = Boolean(data.receipt && data.receipt.degraded);
      showToast(
        isDegraded ? "Text proxy finished in degraded rules-only mode." : "Text proxy request finished.",
        isDegraded ? "warn" : "ok",
      );
    } catch (err) {
      setBannerError(errAlert, err.message || "Proxy request failed.");
      cloudCode.textContent = "Request stopped before upstream.";
      restoredCode.textContent = err.message || "Error";
      lastRestoredText = "";
      copyTextBtn.hidden = true;
      showToast(err.message || "Text proxy error.", "danger");
    } finally {
      setLoading(resultsGrid, loadingStatus, false);
      execBtn.disabled = false;
      execLabel.textContent = "Execute Proxy Request";
    }
  });

  promptInput.value = TEXT_PRESETS.loan();
  analyzeCurrentPrompt();
}

/* -------------------------------------------------------------------------- */
/* Secondary Audit & Evaluation Workspaces                                    */
/* -------------------------------------------------------------------------- */
function initSecondaryWorkspaces() {
  const getPrompt = () => document.getElementById("tPromptInput").value;

  // Cloud Leak Compare
  document.getElementById("compareRunBtn").addEventListener("click", async (event) => {
    const btn = event.currentTarget;
    btn.disabled = true;
    const rawEl = document.getElementById("compareRawCode");
    const maskedEl = document.getElementById("compareMaskedCode");
    const compareAlert = document.getElementById("compareErrorAlert");
    setBannerError(compareAlert, "");
    rawEl.textContent = "Running unprotected call…";
    maskedEl.textContent = "Running protected call…";
    try {
      const [rawOut, maskedOut] = await Promise.allSettled([
        fetchJson("/demo/run", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ text: getPrompt(), proxy: false, stream: false }),
        }),
        fetchJson("/demo/run", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ text: getPrompt(), proxy: true, stream: false }),
        }),
      ]);

      const errs = [];
      if (rawOut.status === "fulfilled") {
        const rawJson = rawOut.value.data;
        rawEl.textContent = rawJson.cloud_saw || JSON.stringify(rawJson, null, 2);
      } else {
        rawEl.textContent = rawOut.reason.message;
        errs.push(`Proxy OFF: ${rawOut.reason.message}`);
      }

      if (maskedOut.status === "fulfilled") {
        const maskedJson = maskedOut.value.data;
        renderTokenNodes(
          maskedEl,
          maskedJson.cloud_saw || JSON.stringify(maskedJson, null, 2),
        );
      } else {
        maskedEl.textContent = maskedOut.reason.message;
        errs.push(`Proxy ON: ${maskedOut.reason.message}`);
      }

      if (errs.length) {
        setBannerError(compareAlert, errs.join(" | "));
        showToast("Side-by-side comparison finished with errors.", "warn");
      } else {
        showToast("Side-by-side comparison updated.", "ok");
      }
    } catch (err) {
      setBannerError(compareAlert, err.message);
      rawEl.textContent = `Error: ${err.message}`;
      maskedEl.textContent = `Error: ${err.message}`;
    } finally {
      btn.disabled = false;
    }
  });

  // Gemma SLM Eval
  document.getElementById("gemmaEvalBtn").addEventListener("click", async (event) => {
    const btn = event.currentTarget;
    btn.disabled = true;
    const rulesEl = document.getElementById("gemmaRulesCode");
    const comboEl = document.getElementById("gemmaComboCode");
    const gemmaAlert = document.getElementById("gemmaErrorAlert");
    setBannerError(gemmaAlert, "");
    rulesEl.textContent = "Evaluating rules baseline…";
    comboEl.textContent = "Evaluating rules + Gemma…";
    try {
      const [rOut, cOut] = await Promise.all([
        fetchJson("/demo/analyze", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ text: getPrompt(), use_gemma: false }),
        }),
        fetchJson("/demo/analyze", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ text: getPrompt(), use_gemma: true }),
        }),
      ]);
      const rData = rOut.data;
      const cData = cOut.data;
      rulesEl.textContent = JSON.stringify(
        {
          engine: "Rules Only",
          timings_ms: rData.timings_ms,
          masked_text: rData.masked_text,
          spans: rData.spans,
        },
        null,
        2,
      );
      comboEl.textContent = JSON.stringify(
        {
          engine: "Rules + Gemma SLM",
          gemma: cData.gemma,
          timings_ms: cData.timings_ms,
          masked_text: cData.masked_text,
          spans: cData.spans,
        },
        null,
        2,
      );
      showToast("SLM evaluation complete.", "ok");
    } catch (err) {
      setBannerError(gemmaAlert, err.message);
      rulesEl.textContent = `Error: ${err.message}`;
      comboEl.textContent = `Error: ${err.message}`;
      showToast(`SLM evaluation failed: ${err.message}`, "danger");
    } finally {
      btn.disabled = false;
    }
  });

  // Fail-Closed Simulation
  const failureAlert = document.getElementById("failureErrorAlert");

  async function sendSim(mode) {
    setBannerError(failureAlert, "");
    try {
      await fetchJson("/demo/simulate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode }),
      });
      await refreshStatus();
      showToast(
        mode === "gemma_down" ? "Simulated SLM timeout enabled." : "Simulation reset to normal.",
        mode === "gemma_down" ? "warn" : "ok",
      );
    } catch (err) {
      setBannerError(failureAlert, err.message);
      showToast(`Simulation update failed: ${err.message}`, "danger");
    }
  }

  async function runFailTest(strict, targetId) {
    const out = document.getElementById(targetId);
    setBannerError(failureAlert, "");
    out.textContent = "Sending request…";
    try {
      const res = await demoFetch("/demo/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: getPrompt(),
          proxy: true,
          use_gemma: true,
          strict,
          simulate_timeout: true,
        }),
      });
      const data = await res.json().catch(() => ({ detail: res.statusText }));
      out.textContent = `HTTP ${res.status}\n` + JSON.stringify(data, null, 2);
      if (strict && res.status === 503) {
        showToast("Fail-closed verified: blocked with HTTP 503.", "ok");
      } else if (!strict && res.ok) {
        showToast("Degraded rules-only fallback verified.", "ok");
      } else {
        showToast(`Fail-closed test returned HTTP ${res.status}.`, "warn");
      }
    } catch (err) {
      setBannerError(failureAlert, err.message);
      out.textContent = `Error: ${err.message}`;
    }
  }

  document.getElementById("simDownBtn").addEventListener("click", () => sendSim("gemma_down"));
  document.getElementById("simResetBtn").addEventListener("click", () => sendSim("reset"));
  document
    .getElementById("testDegradedBtn")
    .addEventListener("click", () => runFailTest(false, "failNonStrictCode"));
  document
    .getElementById("testStrictBtn")
    .addEventListener("click", () => runFailTest(true, "failStrictCode"));

  // SSE Stream Trace
  document.getElementById("streamStartBtn").addEventListener("click", async (event) => {
    const btn = event.currentTarget;
    btn.disabled = true;
    const tbody = document.getElementById("streamTraceBody");
    const streamAlert = document.getElementById("streamErrorAlert");
    setBannerError(streamAlert, "");
    tbody.textContent = "";
    try {
      const res = await demoFetch("/demo/stream-trace", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: getPrompt() }),
      });
      if (!res.ok) {
        const errBody = await res.json().catch(() => ({ detail: res.statusText }));
        throw new Error(`HTTP ${res.status}: ${errBody.detail || res.statusText}`);
      }
      if (!res.body || !res.body.getReader) {
        throw new Error("Streaming response body is unavailable in this browser.");
      }
      const reader = res.body.getReader();
      const decoder = new TextDecoder("utf-8");
      let step = 1;
      let remainder = "";
      let malformedChunks = 0;

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        remainder += decoder.decode(value, { stream: true });
        const lines = remainder.split("\n");
        remainder = lines.pop() || "";

        for (const rawLine of lines) {
          const line = rawLine.trim();
          if (!line.startsWith("data: ")) continue;
          const payload = line.slice(6).trim();
          if (payload === "[DONE]") continue;
          try {
            const item = JSON.parse(payload);
            const tr = el("tr");
            tr.appendChild(el("td", "", `#${step}`));
            tr.appendChild(el("td", "", item.upstream_chunk || "—"));
            tr.appendChild(el("td", "", item.held_buffer || "—"));
            tr.appendChild(el("td", "", item.emitted || "—"));
            tbody.appendChild(tr);
            step += 1;
          } catch (_) {
            malformedChunks += 1;
          }
        }
      }
      if (malformedChunks > 0) {
        setBannerError(streamAlert, `Skipped ${malformedChunks} malformed SSE trace event(s).`);
      }
      if (tbody.children.length === 0) {
        tbody.appendChild(createEmptyRow(4, "No SSE events emitted."));
      } else {
        showToast(`SSE trace completed (${step - 1} chunks).`, "ok");
      }
    } catch (err) {
      setBannerError(streamAlert, err.message);
      tbody.appendChild(createEmptyRow(4, `Stream error: ${err.message}`));
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("benchRefreshBtn").addEventListener("click", loadBenchmarks);
}

async function loadBenchmarks() {
  const datasetsBody = document.getElementById("benchDatasetsBody");
  const textBody = document.getElementById("benchTextBody");
  const visionBody = document.getElementById("benchVisionBody");
  const visionSummary = document.getElementById("benchVisionSummary");
  const visionMeta = document.getElementById("benchVisionMeta");
  const benchAlert = document.getElementById("benchErrorAlert");
  const benchStack = document.getElementById("benchContentStack");
  const benchStatus = document.getElementById("benchLoadingStatus");

  setBannerError(benchAlert, "");
  setLoading(benchStack, benchStatus, true, "Loading benchmark metrics.");

  try {
    const { data } = await fetchJson("/demo/benchmark");
    if (Array.isArray(data.warnings) && data.warnings.length > 0) {
      setBannerError(benchAlert, data.warnings.join(" "));
    }

    datasetsBody.textContent = "";
    const datasetDefs = [
      ["generated", "Generated Synthetic PII"],
      ["heldout", "Held-Out Test Set v1"],
      ["heldout_v2", "Held-Out Challenging v2"],
      ["heldout_v3", "Held-Out Extended Entities v3"],
    ];
    let hasDatasets = false;
    for (const [key, label] of datasetDefs) {
      const ds = data[key];
      if (!ds || !ds.overall) continue;
      hasDatasets = true;
      const ov = ds.overall;
      const tr = el("tr");
      tr.appendChild(el("td", "", label));
      tr.appendChild(el("td", "", `${((ov.precision || 0) * 100).toFixed(2)}%`));
      tr.appendChild(el("td", "", `${((ov.recall || 0) * 100).toFixed(2)}%`));
      tr.appendChild(el("td", "", `${((ov.f1 || 0) * 100).toFixed(2)}%`));
      tr.appendChild(
        el("td", "", `${ov.tp ?? 0} / ${ov.fp ?? 0} / ${ov.fn ?? 0} (${ov.mean_latency_ms ?? 0} ms)`),
      );
      datasetsBody.appendChild(tr);
    }
    if (!hasDatasets) {
      datasetsBody.appendChild(createEmptyRow(5, data.error || "No dataset summary found."));
    }

    textBody.textContent = "";
    const textMetrics = data.metrics || {};
    const dsKeys = Object.keys(textMetrics);
    if (dsKeys.length === 0) {
      textBody.appendChild(createEmptyRow(5, data.error || "No text benchmark results found."));
    } else {
      for (const ent of dsKeys) {
        const m = textMetrics[ent];
        const tr = el("tr");
        tr.appendChild(el("td", "", ent.toUpperCase()));
        tr.appendChild(el("td", "", `${m.tp ?? 0} / ${m.fp ?? 0} / ${m.fn ?? 0}`));
        tr.appendChild(el("td", "", `${(m.precision * 100).toFixed(2)}%`));
        tr.appendChild(el("td", "", `${(m.recall * 100).toFixed(2)}%`));
        tr.appendChild(el("td", "", `${(m.f1 * 100).toFixed(2)}%`));
        textBody.appendChild(tr);
      }
    }

    const vb = data.vision_benchmark;
    visionBody.textContent = "";
    visionSummary.textContent = "";
    if (!vb || !vb.metrics) {
      visionBody.appendChild(
        createEmptyRow(5, "Run `python bench/run.py --vision` to populate Vision metrics."),
      );
      return;
    }

    const meta = vb.metadata || {};
    visionMeta.textContent = `${vb.num_documents || 30} Docs • ${meta.ocr_backend || "rapidocr"}`;

    const ov = vb.overall || {};
    const summaryTiles = [
      ["Unprotected Exposure", `${((ov.unprotected_exposure_rate || 0) * 100).toFixed(2)}%`],
      ["Re-OCR Check (detected items only)", `${((ov.residual_leak_rate || 0) * 100).toFixed(2)}%`],
      ["Exact P / R", `${((ov.precision || 0) * 100).toFixed(1)}% / ${((ov.recall || 0) * 100).toFixed(1)}%`],
      ["Mean Added Latency", `${ov.mean_latency_ms ?? 0} ms`],
    ];
    for (const [label, val] of summaryTiles) {
      const tile = el("div", "metric-tile");
      tile.appendChild(el("dt", "", label));
      tile.appendChild(el("dd", "", val));
      visionSummary.appendChild(tile);
    }

    for (const [ent, em] of Object.entries(vb.metrics)) {
      const tr = el("tr");
      tr.appendChild(el("td", "", ent));
      tr.appendChild(el("td", "", `${(em.precision * 100).toFixed(2)}%`));
      tr.appendChild(el("td", "", `${(em.recall * 100).toFixed(2)}%`));
      tr.appendChild(el("td", "", `${(em.f1 * 100).toFixed(2)}%`));
      tr.appendChild(el("td", "", `${em.tp} / ${em.fp} / ${em.fn}`));
      visionBody.appendChild(tr);
    }
  } catch (err) {
    setBannerError(benchAlert, err.message);
    datasetsBody.textContent = "";
    textBody.textContent = "";
    visionBody.textContent = "";
    datasetsBody.appendChild(createEmptyRow(5, `Error loading benchmarks: ${err.message}`));
    textBody.appendChild(createEmptyRow(5, `Error loading benchmarks: ${err.message}`));
    visionBody.appendChild(createEmptyRow(5, `Error loading benchmarks: ${err.message}`));
  } finally {
    setLoading(benchStack, benchStatus, false);
  }
}

/* -------------------------------------------------------------------------- */
/* Bootstrap                                                                  */
/* -------------------------------------------------------------------------- */
function bootstrap() {
  initThemeControl();
  initVisionWorkspace();
  initTextWorkspace();
  initSecondaryWorkspaces();

  const navButtons = Array.from(document.querySelectorAll(".nav-btn"));
  navButtons.forEach((btn, idx) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    btn.addEventListener("keydown", (event) => {
      let targetIdx = -1;
      if (event.key === "ArrowDown" || event.key === "ArrowRight") {
        targetIdx = (idx + 1) % navButtons.length;
      } else if (event.key === "ArrowUp" || event.key === "ArrowLeft") {
        targetIdx = (idx - 1 + navButtons.length) % navButtons.length;
      } else if (event.key === "Home") {
        targetIdx = 0;
      } else if (event.key === "End") {
        targetIdx = navButtons.length - 1;
      }
      if (targetIdx !== -1) {
        event.preventDefault();
        navButtons[targetIdx].focus();
      }
    });
  });

  const mobileToggle = document.getElementById("mobileNavToggle");
  const navGroups = document.getElementById("primaryNavGroups");
  if (mobileToggle && navGroups) {
    mobileToggle.addEventListener("click", () => {
      const open = mobileToggle.getAttribute("aria-expanded") !== "true";
      setMobileNavOpen(open);
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && mobileToggle.getAttribute("aria-expanded") === "true") {
        setMobileNavOpen(false);
        mobileToggle.focus();
      }
    });
  }

  const retryBtn = document.getElementById("statusRetryBtn");
  if (retryBtn) {
    retryBtn.addEventListener("click", () => refreshStatus({ manual: true }));
  }

  const bindSubmitShortcut = (inputId, formId) => {
    const input = document.getElementById(inputId);
    const form = document.getElementById(formId);
    if (!input || !form) return;
    input.addEventListener("keydown", (event) => {
      if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
        event.preventDefault();
        if (typeof form.requestSubmit === "function") {
          form.requestSubmit();
        } else {
          form.dispatchEvent(new Event("submit", { cancelable: true, bubbles: true }));
        }
      }
    });
  };
  bindSubmitShortcut("visionPromptInput", "visionForm");
  bindSubmitShortcut("tPromptInput", "textRunForm");

  const params = new URLSearchParams(window.location.search);
  const urlTab = params.get("tab");
  const initial = urlTab && VALID_TABS.has(urlTab)
    ? urlTab
    : window.location.pathname.endsWith("/vision")
      ? "vision"
      : "vision";

  switchTab(initial, { pushUrl: false });
  refreshStatus();
  setInterval(() => {
    if (!document.hidden) refreshStatus();
  }, 4000);
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) refreshStatus();
  });
}

bootstrap();
})();
