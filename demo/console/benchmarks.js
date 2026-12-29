(() => {
"use strict";

const ns = (window.VaultProxyConsole = window.VaultProxyConsole || {});

async function loadBenchmarks() {
  const { el, setBannerError, createEmptyRow, setLoading, fetchJson } = ns;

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

ns.loadBenchmarks = loadBenchmarks;
})();
