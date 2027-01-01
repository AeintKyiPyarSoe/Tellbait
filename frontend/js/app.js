/**
 * Primary Application Controller for Scam Detection System (SD-CV)
 */

/**
 * SECURITY: every string that comes from the server (which in turn comes from OCR of an
 * attacker-made screenshot or from pasted text) MUST go through escapeHtml() before it is placed
 * in an HTML template, or be assigned with textContent. Never interpolate it raw.
 */
function escapeHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

/** Turns a failed fetch Response into a readable Error (handles FastAPI's 422 list format). */
async function readApiError(resp, fallback) {
  let message = fallback;
  try {
    const body = await resp.json();
    if (typeof body.detail === "string") {
      message = body.detail;
    } else if (Array.isArray(body.detail) && body.detail.length) {
      message = body.detail.map(d => d.msg || "Invalid input").join("; ");
    }
  } catch (e) {
    /* non-JSON error body: keep fallback */
  }
  return new Error(message);
}

const SEVERITY_TIERS = ["low", "medium", "high", "critical"];
function safeTier(value, fallback) {
  const t = String(value || "").toLowerCase();
  return SEVERITY_TIERS.includes(t) ? t : fallback;
}

document.addEventListener("DOMContentLoaded", () => {
  // DOM Elements
  const uploadSection = document.getElementById("uploadSection");
  const processingSection = document.getElementById("processingSection");
  const resultsSection = document.getElementById("resultsSection");

  const dropzone = document.getElementById("dropzone");
  const fileInput = document.getElementById("fileInput");
  const browseBtn = document.getElementById("browseBtn");
  const newScanBtn = document.getElementById("newScanBtn");

  const modeScreenshotBtn = document.getElementById("modeScreenshotBtn");
  const modeTextBtn = document.getElementById("modeTextBtn");
  const textPasteCard = document.getElementById("textPasteCard");
  const textInputArea = document.getElementById("textInputArea");
  const textCharCount = document.getElementById("textCharCount");
  const pasteClipboardBtn = document.getElementById("pasteClipboardBtn");
  const scanTextBtn = document.getElementById("scanTextBtn");

  const themeToggleBtn = document.getElementById("themeToggleBtn");
  const helpModalBtn = document.getElementById("helpModalBtn");
  const helpModal = document.getElementById("helpModal");
  const closeHelpBtn = document.getElementById("closeHelpBtn");

  const emergencyToggleBtn = document.getElementById("emergencyToggleBtn");
  const emergencyDrawer = document.getElementById("emergencyDrawer");

  const thumbsUpBtn = document.getElementById("thumbsUpBtn");
  const thumbsDownBtn = document.getElementById("thumbsDownBtn");
  const surveyDetails = document.getElementById("surveyDetails");
  const submitFeedbackBtn = document.getElementById("submitFeedbackBtn");
  const feedbackConfirmation = document.getElementById("feedbackConfirmation");

  let currentScanId = null;
  let feedbackHelpful = null;

  // Initialize Canvas Inspector
  const inspector = new VisualInspector("canvasStage", "screenshotDisplay", "svgOverlay");

  // 1. Theme Toggle
  if (themeToggleBtn) {
    themeToggleBtn.addEventListener("click", () => {
      document.body.classList.toggle("theme-dark");
      themeToggleBtn.textContent = document.body.classList.contains("theme-dark") ? "☀️" : "🌙";
    });
  }

  // 2. Help Modal
  if (helpModalBtn && helpModal && closeHelpBtn) {
    const openHelp = () => {
      helpModal.classList.add("open");
      closeHelpBtn.focus();
    };
    const closeHelp = () => {
      if (!helpModal.classList.contains("open")) return;
      helpModal.classList.remove("open");
      helpModalBtn.focus();
    };
    helpModalBtn.addEventListener("click", openHelp);
    closeHelpBtn.addEventListener("click", closeHelp);
    helpModal.addEventListener("click", (e) => {
      if (e.target === helpModal) closeHelp();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeHelp();
      // The close button is the only control in the window: keep Tab inside it
      if (e.key === "Tab" && helpModal.classList.contains("open")) {
        e.preventDefault();
        closeHelpBtn.focus();
      }
    });
  }

  // 3. Emergency Accordion
  if (emergencyToggleBtn && emergencyDrawer) {
    emergencyToggleBtn.addEventListener("click", () => {
      const isOpen = emergencyDrawer.classList.toggle("open");
      emergencyToggleBtn.setAttribute("aria-expanded", String(isOpen));
    });
  }

  // 4. Input Mode Switching (Screenshot vs Copied Text)
  function setInputMode(mode) {
    if (mode === "text") {
      if (modeTextBtn) {
        modeTextBtn.classList.add("active");
        modeTextBtn.setAttribute("aria-selected", "true");
      }
      if (modeScreenshotBtn) {
        modeScreenshotBtn.classList.remove("active");
        modeScreenshotBtn.setAttribute("aria-selected", "false");
      }
      if (dropzone) dropzone.style.display = "none";
      if (textPasteCard) textPasteCard.style.display = "block";
      if (textInputArea) textInputArea.focus();
    } else {
      if (modeScreenshotBtn) {
        modeScreenshotBtn.classList.add("active");
        modeScreenshotBtn.setAttribute("aria-selected", "true");
      }
      if (modeTextBtn) {
        modeTextBtn.classList.remove("active");
        modeTextBtn.setAttribute("aria-selected", "false");
      }
      if (dropzone) dropzone.style.display = "block";
      if (textPasteCard) textPasteCard.style.display = "none";
    }
  }

  if (modeScreenshotBtn) {
    modeScreenshotBtn.addEventListener("click", () => setInputMode("screenshot"));
  }
  if (modeTextBtn) {
    modeTextBtn.addEventListener("click", () => setInputMode("text"));
  }

  // 4b. Copied Text Input Handlers
  function updateTextCharCount() {
    if (!textInputArea) return;
    const len = textInputArea.value.length;
    if (textCharCount) {
      textCharCount.textContent = `${len} character${len === 1 ? "" : "s"}`;
    }
    if (scanTextBtn) {
      scanTextBtn.disabled = textInputArea.value.trim().length < 3;
    }
  }

  if (textInputArea) {
    textInputArea.addEventListener("input", updateTextCharCount);
  }

  if (pasteClipboardBtn) {
    pasteClipboardBtn.addEventListener("click", async () => {
      try {
        const text = await navigator.clipboard.readText();
        if (text) {
          textInputArea.value = text;
          updateTextCharCount();
          textInputArea.focus();
        }
      } catch (err) {
        alert("Clipboard access was blocked by browser permissions. Please paste directly using Ctrl + V.");
      }
    });
  }

  if (scanTextBtn) {
    scanTextBtn.addEventListener("click", () => {
      const text = textInputArea.value.trim();
      if (text.length >= 3) {
        uploadAndAnalyzeText(text);
      }
    });
  }

  // 4c. File Ingestion Handlers
  if (browseBtn && fileInput) {
    browseBtn.addEventListener("click", () => fileInput.click());
  }

  if (fileInput) {
    // Without this, choosing the same file again after a failed scan would do nothing
    fileInput.addEventListener("click", () => { fileInput.value = ""; });
    fileInput.addEventListener("change", (e) => {
      if (e.target.files && e.target.files[0]) {
        uploadAndAnalyze(e.target.files[0]);
      }
    });
  }

  // Drag and Drop
  if (dropzone) {
    ["dragenter", "dragover"].forEach(event => {
      dropzone.addEventListener(event, (e) => {
        e.preventDefault();
        dropzone.classList.add("dragover");
      });
    });

    ["dragleave", "drop"].forEach(event => {
      dropzone.addEventListener(event, (e) => {
        e.preventDefault();
        dropzone.classList.remove("dragover");
      });
    });

    dropzone.addEventListener("drop", (e) => {
      if (e.dataTransfer.files && e.dataTransfer.files[0]) {
        uploadAndAnalyze(e.dataTransfer.files[0]);
      }
    });

    dropzone.addEventListener("click", (e) => {
      // fileInput.click() bubbles back up to the dropzone: ignore that second click
      if (e.target !== browseBtn && e.target !== fileInput) {
        fileInput.click();
      }
    });

    dropzone.addEventListener("keydown", (e) => {
      if (e.target === dropzone && (e.key === "Enter" || e.key === " ")) {
        e.preventDefault();
        fileInput.click();
      }
    });
  }

  // Clipboard Paste (Ctrl+V anywhere on window)
  window.addEventListener("paste", (e) => {
    const items = (e.clipboardData || e.originalEvent?.clipboardData)?.items;
    let hasImage = false;
    if (items) {
      for (let item of items) {
        if (item.kind === "file" && item.type.startsWith("image/")) {
          const file = item.getAsFile();
          uploadAndAnalyze(file);
          hasImage = true;
          break;
        }
      }
    }

    // If no image pasted and user is on upload screen and not currently typing in textarea
    if (!hasImage && uploadSection && uploadSection.classList.contains("active")) {
      const text = (e.clipboardData || window.clipboardData)?.getData("text");
      if (text && text.trim().length > 0 && document.activeElement !== textInputArea) {
        setInputMode("text");
        if (textInputArea) {
          textInputArea.value = text;
          updateTextCharCount();
        }
      }
    }
  });

  // 1-Click Sample Chips
  const sampleChips = document.querySelectorAll(".sample-chip");
  sampleChips.forEach(chip => {
    chip.addEventListener("click", async () => {
      const sampleId = chip.getAttribute("data-sample");
      switchView("processing");
      const stopAnim = animatePipeline();
      try {
        // Fetch sample image directly from server
        const resp = await fetch(`/api/v1/samples/${encodeURIComponent(sampleId)}/image`);
        if (!resp.ok) throw new Error("Could not load sample image asset");
        const blob = await resp.blob();
        const file = new File([blob], `${sampleId}.png`, { type: "image/png" });
        await executeScanRequest(file);
      } catch (err) {
        alert("Error testing sample: " + err.message);
        switchView("upload");
      } finally {
        stopAnim();
      }
    });
  });

  // New Scan Button
  if (newScanBtn) {
    newScanBtn.addEventListener("click", () => {
      switchView("upload");
      if (fileInput) fileInput.value = "";
      if (textInputArea) {
        textInputArea.value = "";
        updateTextCharCount();
      }
    });
  }

  // View Switcher
  function switchView(viewName) {
    uploadSection.classList.remove("active");
    processingSection.classList.remove("active");
    resultsSection.classList.remove("active");

    if (viewName === "upload") uploadSection.classList.add("active");
    if (viewName === "processing") processingSection.classList.add("active");
    if (viewName === "results") {
      resultsSection.classList.add("active");
      window.scrollTo(0, 0);
    }
  }

  // Animated Pipeline Progress
  function animatePipeline() {
    const progressBar = document.getElementById("pipelineProgress");
    const steps = [
      document.getElementById("step-ocr"),
      document.getElementById("step-cv"),
      document.getElementById("step-url"),
      document.getElementById("step-nlp")
    ];

    if (progressBar) progressBar.style.width = "25%";
    steps.forEach((s, idx) => {
      s.className = idx === 0 ? "step-item active" : "step-item pending";
      s.querySelector(".step-icon").textContent = idx === 0 ? "🔄" : "⏳";
    });

    let current = 0;
    const interval = setInterval(() => {
      if (current < steps.length - 1) {
        steps[current].className = "step-item done";
        steps[current].querySelector(".step-icon").textContent = "✅";
        current++;
        steps[current].className = "step-item active";
        steps[current].querySelector(".step-icon").textContent = "🔄";
        if (progressBar) progressBar.style.width = `${((current + 1) / steps.length) * 90}%`;
      }
    }, 450);

    return () => clearInterval(interval);
  }

  // Execute Upload
  async function uploadAndAnalyze(file) {
    switchView("processing");
    const stopAnim = animatePipeline();

    try {
      await executeScanRequest(file);
    } catch (err) {
      alert("Scan failed: " + err.message);
      switchView("upload");
    } finally {
      stopAnim();
    }
  }

  async function executeScanRequest(file) {
    const formData = new FormData();
    formData.append("file", file);

    const resp = await fetch("/api/v1/scan", {
      method: "POST",
      body: formData
    });

    if (!resp.ok) {
      throw await readApiError(resp, "Server analysis error");
    }

    const data = await resp.json();
    currentScanId = data.scan_id;
    renderResults(data);
    switchView("results");
  }

  // Execute Direct Copied Text Analysis
  async function uploadAndAnalyzeText(text) {
    switchView("processing");
    const titleEl = document.querySelector(".processing-title");
    const descEl = document.querySelector(".processing-desc");
    const origTitle = titleEl ? titleEl.textContent : "Analyzing Your Screenshot...";
    const origDesc = descEl ? descEl.textContent : "Please hold on while our multimodal AI checks the image.";

    if (titleEl) titleEl.textContent = "Analyzing Copied Text...";
    if (descEl) descEl.textContent = "Please hold on while Tellbait verifies text patterns, links, and brand deception.";

    const stopAnim = animatePipeline();

    try {
      await executeTextScanRequest(text);
    } catch (err) {
      alert("Text scan failed: " + err.message);
      switchView("upload");
    } finally {
      stopAnim();
      if (titleEl) titleEl.textContent = origTitle;
      if (descEl) descEl.textContent = origDesc;
    }
  }

  async function executeTextScanRequest(text) {
    const resp = await fetch("/api/v1/scan/text", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text })
    });

    if (!resp.ok) {
      throw await readApiError(resp, "Server text analysis error");
    }

    const data = await resp.json();
    currentScanId = data.scan_id;
    renderResults(data);
    switchView("results");
  }

  // Render Analysis Results
  function renderResults(data) {
    // 1. Meta
    document.getElementById("scanIdDisplay").textContent = String(data.scan_id || "").substring(0, 12);
    document.getElementById("scanLatency").textContent = ((Number(data.total_latency_ms) || 0) / 1000).toFixed(2);

    const langMap = {
      th: "🇹🇭 Thai",
      en: "🇬🇧 English",
      es: "🇪🇸 Spanish",
      fr: "🇫🇷 French",
      de: "🇩🇪 German",
      zh: "🇨🇳 Chinese",
      ja: "🇯🇵 Japanese"
    };
    const assessment = data.risk_assessment || { composite_risk_score: 0, severity_tier: "LOW" };
    const langs = (assessment && assessment.detected_languages && assessment.detected_languages.length) ?
                  assessment.detected_languages :
                  ((data.ocr_extraction && data.ocr_extraction.detected_languages) || ["en"]);
    const unsupportedLangs = assessment.unsupported_languages || [];
    const langDisplay = document.getElementById("detectedLanguagesDisplay");
    if (langDisplay) {
      let label = langs.map(l => langMap[l] || l.toUpperCase()).join(", ");
      if (assessment.is_language_supported === false && unsupportedLangs.length > 0) {
        label += ` (⚠️ Unsupported: ${unsupportedLangs.map(l => l.toUpperCase()).join(", ")})`;
      }
      langDisplay.textContent = label;
    }

    // Unsupported Language Alert Box
    const unsupportedAlert = document.getElementById("unsupportedLangAlert");
    if (unsupportedAlert) {
      if (assessment.is_language_supported === false) {
        unsupportedAlert.style.display = "flex";
        const msgEl = document.getElementById("unsupportedLangMessage");
        if (msgEl) {
          msgEl.textContent = assessment.language_warning || 
            "The text in this screenshot contains a language not fully supported by Tellbait. Analysis accuracy may be limited. Supported languages: Thai, English, Spanish, French, German, Chinese, and Japanese.";
        }
      } else {
        unsupportedAlert.style.display = "none";
      }
    }

    const score = Math.max(0, Math.min(100, Number(assessment.composite_risk_score) || 0));
    const tier = safeTier(assessment.severity_tier, "low").toUpperCase(); // 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'

    // 2. Verdict Banner & Gauge
    const verdictCard = document.getElementById("verdictCard");
    verdictCard.className = `verdict-banner ${tier.toLowerCase()}`;

    const scoreNum = document.getElementById("scoreNumber");
    scoreNum.textContent = score;

    // Animate circular gauge (circumference: 2 * pi * 50 = ~314)
    const gaugeCircle = document.getElementById("gaugeScoreCircle");
    const offset = 314 - (314 * score) / 100;
    gaugeCircle.style.strokeDashoffset = offset;

    const tierBadge = document.getElementById("tierBadge");
    const headline = document.getElementById("verdictHeadline");
    const summary = document.getElementById("verdictSummary");

    if (tier === "CRITICAL") {
      tierBadge.textContent = "🔴 CRITICAL SCAM RISK";
      headline.textContent = "High Likelihood of Fraudulent Attack";
    } else if (tier === "HIGH") {
      tierBadge.textContent = "🟠 HIGH SCAM RISK";
      headline.textContent = "Suspicious Phishing Indicators Detected";
    } else if (tier === "MEDIUM") {
      tierBadge.textContent = "⚠️ MEDIUM RISK";
      headline.textContent = "Caution Advised - Unverified Sender";
    } else {
      // Guardrail: Never say Safe
      tierBadge.textContent = "🟢 FEW SCAM INDICATORS DETECTED";
      headline.textContent = "Low Apparent Scam Activity";
    }
    const isUnclear = (assessment.indicators || []).some(i => i.indicator_code === "IND_UNCLEAR_IMAGE");
    if (isUnclear && tier === "LOW") {
      tierBadge.textContent = "⚠️ IMAGE TEXT UNCLEAR";
      headline.textContent = "Not Enough Readable Text to Judge";
    }

    summary.textContent = assessment.executive_summary;

    // 3. Configure Visual Inspector vs Copied Text Inspector
    const isTextScan = !data.raw_image_url;
    const canvasStage = document.getElementById("canvasStage");
    const textInspectorView = document.getElementById("textInspectorView");
    const viewToggleBtn = document.getElementById("viewToggleBtn");
    const zoomInBtn = document.getElementById("zoomInBtn");
    const zoomOutBtn = document.getElementById("zoomOutBtn");
    const zoomResetBtn = document.getElementById("zoomResetBtn");
    const inspectorCaption = document.querySelector(".inspector-caption");
    const indicatorCountBadge = document.getElementById("indicatorCountBadge");

    if (isTextScan) {
      if (canvasStage) canvasStage.style.display = "none";
      if (textInspectorView) textInspectorView.style.display = "block";
      if (viewToggleBtn) viewToggleBtn.style.display = "none";
      if (zoomInBtn) zoomInBtn.style.display = "none";
      if (zoomOutBtn) zoomOutBtn.style.display = "none";
      if (zoomResetBtn) zoomResetBtn.style.display = "none";
      if (inspectorCaption) {
        inspectorCaption.textContent = "💡 Review sentence threat classifications and extracted risk indicators from the copied message.";
      }
      if (indicatorCountBadge) {
        const hazardCount = (assessment.indicators || []).filter(i => Number(i.weight_applied) > 0).length;
        indicatorCountBadge.textContent = `${hazardCount} Threat${hazardCount === 1 ? "" : "s"} Detected`;
      }
      renderTextInspector(data);
    } else {
      if (canvasStage) canvasStage.style.display = "block";
      if (textInspectorView) textInspectorView.style.display = "none";
      if (viewToggleBtn) viewToggleBtn.style.display = "inline-block";
      if (zoomInBtn) zoomInBtn.style.display = "inline-flex";
      if (zoomOutBtn) zoomOutBtn.style.display = "inline-flex";
      if (zoomResetBtn) zoomResetBtn.style.display = "inline-flex";
      if (inspectorCaption) {
        inspectorCaption.textContent = "💡 Click on any highlight box or hover to reveal why it was flagged. Ctrl + wheel zooms, drag to move.";
      }
      inspector.loadScan(data);
    }

    // 4. Render Finding Cards (Screen 5)
    const cardsContainer = document.getElementById("findingCardsContainer");
    cardsContainer.innerHTML = "";

    const indicators = assessment.indicators || [];
    if (indicators.length === 0) {
      cardsContainer.innerHTML = `
        <div class="finding-card" style="border-left-color: var(--color-low);">
          <div class="finding-header">
            <span class="finding-title">🟢 No Scam Indicators Found</span>
          </div>
          <p class="finding-explanation">No urgent coercion, credential traps, or known malicious domains were detected. This does not guarantee the message is safe.</p>
        </div>
      `;
    } else {
      indicators.forEach((ind, idx) => {
        const card = document.createElement("div");
        card.className = "finding-card";
        card.id = `finding-card-${idx}`;
        
        const weight = Number(ind.weight_applied || ind.weight) || 0;
        const borderColor = weight >= 25 ? "var(--color-critical)" :
                           weight >= 15 ? "var(--color-high)" :
                           weight > 0 ? "var(--color-medium)" : "var(--color-primary)";
        card.style.borderLeftColor = borderColor;

        const reasonText = ind.layman_explanation || ind.explanation || "";

        card.innerHTML = `
          <div class="finding-header">
            <span class="finding-title">[${idx + 1}] ${escapeHtml(ind.title)}</span>
            <span class="finding-weight">${weight > 0 ? `+${weight} Risk` : "Info"}</span>
          </div>
          <div class="finding-reason-block">
            <span class="finding-reason-tag">REASON:</span>
            <p class="finding-explanation">${escapeHtml(reasonText)}</p>
          </div>
        `;

        if (!isTextScan) {
          card.addEventListener("mouseenter", () => inspector.highlightItem(idx));
          card.addEventListener("mouseleave", () => inspector.clearHighlight());
          card.addEventListener("click", () => inspector.selectItem(idx));
          card.tabIndex = 0;
          card.addEventListener("focus", () => inspector.highlightItem(idx));
          card.addEventListener("blur", () => inspector.clearHighlight());
          card.addEventListener("keydown", (e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              inspector.selectItem(idx);
            }
          });
        }
        cardsContainer.appendChild(card);
      });
    }

    // 4b. Render Sentence-by-Sentence Text Classification
    const sentencesContainer = document.getElementById("sentenceClassificationsContainer");
    const sentenceList = assessment.sentence_classifications || [];
    const scoreBadge = document.getElementById("textPhishingScoreBadge");
    
    if (scoreBadge) {
      const phishingCount = sentenceList.filter(s => s.is_phishing_cue).length;
      scoreBadge.textContent = `${phishingCount} / ${sentenceList.length} Lines Flagged`;
      scoreBadge.className = phishingCount > 0 ? "badge-count" : "badge-count low";
    }

    if (sentencesContainer) {
      sentencesContainer.innerHTML = "";
      if (sentenceList.length === 0) {
        sentencesContainer.innerHTML = `<p class="sentence-reason">No readable text segments extracted from screenshot.</p>`;
      } else {
        sentenceList.forEach(s => {
          const card = document.createElement("div");
          const isPhish = s.is_phishing_cue;
          const threatClass = safeTier(s.threat_level, "medium");
          card.className = `sentence-card ${isPhish ? 'phishing ' + threatClass : 'neutral'}`;
          
          card.innerHTML = `
            <div class="sentence-card-header">
              <span class="sentence-badge ${isPhish ? 'phishing' : 'neutral'}">
                ${isPhish ? '⚠️ ' + escapeHtml(s.category) : '🟢 Neutral'}
              </span>
              ${isPhish ? `<span class="finding-weight">+${Number(s.weight) || 0}</span>` : ''}
            </div>
            <span class="sentence-quote">"${escapeHtml(s.sentence)}"</span>
            <span class="sentence-reason">${escapeHtml(s.explanation)}</span>
          `;
          sentencesContainer.appendChild(card);
        });
      }
    }

    // 5. Render Action Checklist (Screen 6)
    const actionList = document.getElementById("actionList");
    actionList.innerHTML = "";
    const actions = assessment.actions || [];
    actions.forEach(act => {
      const li = document.createElement("li");
      li.className = "action-item";
      li.innerHTML = `
        <span class="action-rank">${Number(act.priority_rank) || ""}</span>
        <div class="action-text">${escapeHtml(act.instruction_text)}</div>
      `;
      actionList.appendChild(li);
    });

    resetFeedback();
  }

  // Each scan starts with an empty feedback form
  function resetFeedback() {
    feedbackHelpful = null;
    surveyDetails.style.display = "none";
    feedbackConfirmation.style.display = "none";
    [thumbsUpBtn, thumbsDownBtn].forEach(b => { if (b) b.style.borderColor = ""; });
    document.getElementById("feedbackComment").value = "";
    document.querySelectorAll('input[name="clarity"], input[name="accuracy"]').forEach(r => { r.checked = false; });
    document.getElementById("feedbackHint").style.display = "none";
  }

  function chosenRating(name) {
    const el = document.querySelector(`input[name="${name}"]:checked`);
    return el ? parseInt(el.value, 10) : null;
  }

  // Render Text Line Rows in Text Inspector (Screen 4 Alternative)
  function renderTextInspector(data) {
    const container = document.getElementById("textLinesContainer");
    if (!container) return;
    container.innerHTML = "";

    const assessment = data.risk_assessment || {};
    const sentenceList = assessment.sentence_classifications || [];

    if (sentenceList.length === 0) {
      const rawText = data.ocr_extraction?.raw_text || "No text lines detected.";
      container.innerHTML = `<div class="text-line-row threat-low"><div class="line-content">${escapeHtml(rawText)}</div></div>`;
      return;
    }

    sentenceList.forEach((s, idx) => {
      const row = document.createElement("div");
      const isPhish = s.is_phishing_cue;
      const threatClass = safeTier(s.threat_level, isPhish ? "medium" : "low");
      row.className = `text-line-row threat-${threatClass}`;
      row.id = `text-line-row-${idx}`;

      const categoryLabel = s.category ? s.category.toUpperCase() : "ALERT";
      row.innerHTML = `
        <div class="line-meta-row">
          <span class="line-cue-badge ${threatClass}">
            ${isPhish ? "⚠️ " + escapeHtml(categoryLabel) : "🟢 Neutral"}
          </span>
          ${isPhish && s.weight ? `<span class="finding-weight">+${Number(s.weight) || 0} Risk</span>` : ""}
        </div>
        <div class="line-content" style="font-weight: 500; margin-top: 4px;">"${escapeHtml(s.sentence)}"</div>
        ${s.explanation ? `<div class="line-explanation">${escapeHtml(s.explanation)}</div>` : ""}
      `;
      container.appendChild(row);
    });
  }

  // Feedback Submission
  if (thumbsUpBtn && thumbsDownBtn) {
    thumbsUpBtn.addEventListener("click", () => {
      feedbackHelpful = true;
      thumbsUpBtn.style.borderColor = "var(--color-primary)";
      thumbsDownBtn.style.borderColor = "var(--border-strong)";
      surveyDetails.style.display = "block";
    });

    thumbsDownBtn.addEventListener("click", () => {
      feedbackHelpful = false;
      thumbsDownBtn.style.borderColor = "var(--color-critical)";
      thumbsUpBtn.style.borderColor = "var(--border-strong)";
      surveyDetails.style.display = "block";
    });
  }

  if (submitFeedbackBtn) {
    submitFeedbackBtn.addEventListener("click", async () => {
      if (!currentScanId) return;

      const clarity = chosenRating("clarity");
      const accuracy = chosenRating("accuracy");
      const hint = document.getElementById("feedbackHint");
      const isComplete = clarity !== null && accuracy !== null;
      hint.style.display = isComplete ? "none" : "block";
      if (!isComplete) return; // never invent a rating the user did not give
      const comment = document.getElementById("feedbackComment").value.slice(0, 2000);

      try {
        const resp = await fetch(`/api/v1/feedback/${encodeURIComponent(currentScanId)}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            is_helpful: feedbackHelpful !== null ? feedbackHelpful : true,
            clarity_rating: clarity,
            perceived_accuracy_rating: accuracy,
            user_comment: comment
          })
        });

        if (resp.ok) {
          surveyDetails.style.display = "none";
          feedbackConfirmation.style.display = "block";
        } else {
          throw await readApiError(resp, "The server did not accept the feedback");
        }
      } catch (err) {
        alert("Failed to submit feedback: " + err.message);
      }
    });
  }
});
