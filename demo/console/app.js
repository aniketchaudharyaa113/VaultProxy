(() => {
"use strict";

const ns = (window.VaultProxyConsole = window.VaultProxyConsole || {});
const {
  VALID_TABS,
  TAB_TITLES,
  fetchJson,
  showToast,
  initThemeControl,
  initVisionWorkspace,
  initTextWorkspace,
  initSecondaryWorkspaces,
  loadBenchmarks,
  t,
  applyI18n,
  setDirection,
} = ns;

const state = {
  activeTab: "vision",
  visionDataUri: "",
  visionFileName: "",
  visionFileBytes: 0,
  visionIsPdf: false,
  visionRestoredText: "",
  analyzeTimer: null,
};
ns.state = state;

const STATUS_POLL_BASE_MS = 4000;
const STATUS_POLL_MAX_MS = 60000;
const STATUS_IDLE_AFTER_MS = 30000;

let statusInFlight = false;
let statusPollTimer = null;
let statusFailures = 0;
let idleBackoffSteps = 0;
let lastUserActivityAt = Date.now();
let currentScheduledDelayMs = STATUS_POLL_BASE_MS;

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

function computeNextStatusDelayMs() {
  if (statusFailures > 0) {
    return Math.min(STATUS_POLL_MAX_MS, STATUS_POLL_BASE_MS * (2 ** statusFailures));
  }
  const isIdle = document.hidden || Date.now() - lastUserActivityAt >= STATUS_IDLE_AFTER_MS;
  if (isIdle) {
    idleBackoffSteps = Math.min(idleBackoffSteps + 1, 4);
    return Math.min(STATUS_POLL_MAX_MS, STATUS_POLL_BASE_MS * (2 ** idleBackoffSteps));
  }
  idleBackoffSteps = 0;
  return STATUS_POLL_BASE_MS;
}

function scheduleNextStatusPoll(delayMs) {
  if (statusPollTimer !== null) {
    clearTimeout(statusPollTimer);
    statusPollTimer = null;
  }
  currentScheduledDelayMs = delayMs;
  statusPollTimer = setTimeout(() => {
    statusPollTimer = null;
    if (document.hidden) {
      scheduleNextStatusPoll(computeNextStatusDelayMs());
      return;
    }
    refreshStatus();
  }, delayMs);
}

function markUserActive() {
  lastUserActivityAt = Date.now();
  const wasIdle = idleBackoffSteps > 0;
  idleBackoffSteps = 0;
  if (
    wasIdle &&
    statusFailures === 0 &&
    !statusInFlight &&
    currentScheduledDelayMs > STATUS_POLL_BASE_MS
  ) {
    scheduleNextStatusPoll(STATUS_POLL_BASE_MS);
  }
}

async function refreshStatus({ manual = false, resetBackoff = false } = {}) {
  if (resetBackoff) {
    statusFailures = 0;
    idleBackoffSteps = 0;
  }
  if (statusInFlight) {
    return;
  }
  statusInFlight = true;

  const banner = document.getElementById("statusErrorBanner");
  const bannerText = document.getElementById("statusErrorText");
  try {
    const { data: s } = await fetchJson("/demo/status");
    statusFailures = 0;
    if (banner) banner.hidden = true;
    if (bannerText) bannerText.textContent = "";

    const vChip = document.getElementById("chipVision");
    const vText = document.getElementById("chipVisionText");
    vChip.className = "telemetry-chip " + (s.vision_enabled ? "is-ok" : "");
    vText.textContent = s.vision_enabled
      ? t("status.vision.on", { backend: s.vision_ocr_backend })
      : t("status.vision.policy");

    const gChip = document.getElementById("chipGemma");
    const gText = document.getElementById("chipGemmaText");
    gChip.className = "telemetry-chip " + (s.reachable ? "is-ok" : "is-warn");
    gText.textContent = t(
      s.reachable ? "status.gemma.ready" : "status.gemma.offline",
      { model: s.model_name },
    );

    document.getElementById("chipStrictText").textContent = t("status.strict", {
      state: s.strict_mode ? "ON" : "OFF",
    });
    document.getElementById("chipUpstreamText").textContent = t("status.upstream", {
      host: s.upstream_host,
    });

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
    statusFailures = Math.min(statusFailures + 1, 6);
    if (banner && bannerText) {
      bannerText.textContent = `⚠️ Unable to reach /demo/status — ${err.message}`;
      banner.hidden = false;
    }
    if (manual) {
      showToast(`Status refresh failed: ${err.message}`, "danger");
    }
  } finally {
    statusInFlight = false;
    scheduleNextStatusPoll(computeNextStatusDelayMs());
  }
}

ns.refreshStatus = refreshStatus;
ns.switchTab = switchTab;

function bootstrap() {
  setDirection();
  applyI18n();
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
    retryBtn.addEventListener("click", () => refreshStatus({ manual: true, resetBackoff: true }));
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

  ["pointerdown", "keydown", "input", "change", "focus"].forEach((evt) => {
    document.addEventListener(evt, markUserActive, { passive: true, capture: true });
  });

  const params = new URLSearchParams(window.location.search);
  const urlTab = params.get("tab");
  const initial = urlTab && VALID_TABS.has(urlTab) ? urlTab : "vision";

  switchTab(initial, { pushUrl: false });
  refreshStatus();
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) {
      lastUserActivityAt = Date.now();
      idleBackoffSteps = 0;
      refreshStatus();
    }
  });
}

bootstrap();
})();
