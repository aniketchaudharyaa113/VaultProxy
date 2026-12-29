(() => {
"use strict";

const ns = (window.VaultProxyConsole = window.VaultProxyConsole || {});

function initTextWorkspace() {
  const { state, TEXT_PRESETS, el, renderTokenNodes, setBannerError, setLoading, showToast, fetchJson } = ns;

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

ns.initTextWorkspace = initTextWorkspace;
})();
