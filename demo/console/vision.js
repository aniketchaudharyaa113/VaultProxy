(() => {
"use strict";

const ns = (window.VaultProxyConsole = window.VaultProxyConsole || {});

function initVisionWorkspace() {
  const { state, el, renderTokenNodes, announce, setBannerError, setLoading, showToast, demoFetch, fetchJson } = ns;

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

ns.initVisionWorkspace = initVisionWorkspace;
})();
