(() => {
"use strict";

const ns = (window.VaultProxyConsole = window.VaultProxyConsole || {});

function initSecondaryWorkspaces() {
  const { el, renderTokenNodes, setBannerError, createEmptyRow, showToast, demoFetch, fetchJson } = ns;
  const getPrompt = () => document.getElementById("tPromptInput").value;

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

  const failureAlert = document.getElementById("failureErrorAlert");

  async function sendSim(mode) {
    setBannerError(failureAlert, "");
    try {
      await fetchJson("/demo/simulate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode }),
      });
      await ns.refreshStatus({ resetBackoff: true });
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

  document.getElementById("benchRefreshBtn").addEventListener("click", () => ns.loadBenchmarks());
}

ns.initSecondaryWorkspaces = initSecondaryWorkspaces;
})();
