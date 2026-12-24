/**
 * Canvas & SVG Visual Inspector Component
 * Handles pan/zoom, interactive thin bounding boxes, reason tooltips,
 * and bi-directional card synchronization.
 */

class VisualInspector {
  constructor(stageId, imgId, svgId) {
    this.stage = document.getElementById(stageId);
    this.img = document.getElementById(imgId);
    this.svg = document.getElementById(svgId);
    this.zoomScale = 1.0;
    this.minZoom = 0.5;
    this.maxZoom = 5.0;
    this.baseWidth = 0;
    this.viewport = document.getElementById("viewportContainer");
    this.activeIndicatorIndex = null;
    this.pinnedIndicatorIndex = null;
    this.indicators = [];
    this.rawUrl = null;
    this.annotatedUrl = null;
    this.isAnnotatedView = true;

    // Badges Container for numbered indicator tags
    this.badgesContainer = document.getElementById("bboxBadgesContainer");
    if (!this.badgesContainer && this.stage) {
      this.badgesContainer = document.createElement("div");
      this.badgesContainer.id = "bboxBadgesContainer";
      this.badgesContainer.className = "bbox-badges-container";
      this.stage.appendChild(this.badgesContainer);
    }

    // Floating Tooltip for revealing layman explanations
    this.tooltip = document.getElementById("inspectorTooltip");
    if (!this.tooltip && this.stage) {
      this.tooltip = document.createElement("div");
      this.tooltip.id = "inspectorTooltip";
      this.tooltip.className = "inspector-floating-tooltip";
      this.tooltip.style.display = "none";
      this.stage.appendChild(this.tooltip);
    }

    this.initControls();
    this.initPanAndWheel();
  }

  initControls() {
    const zoomInBtn = document.getElementById("zoomInBtn");
    const zoomOutBtn = document.getElementById("zoomOutBtn");
    const zoomResetBtn = document.getElementById("zoomResetBtn");
    const viewToggleBtn = document.getElementById("viewToggleBtn");

    if (zoomInBtn) zoomInBtn.addEventListener("click", () => this.zoom(0.2));
    if (zoomOutBtn) zoomOutBtn.addEventListener("click", () => this.zoom(-0.2));
    if (zoomResetBtn) zoomResetBtn.addEventListener("click", () => this.resetZoom());

    if (viewToggleBtn) {
      viewToggleBtn.addEventListener("click", () => {
        this.isAnnotatedView = !this.isAnnotatedView;
        if (this.isAnnotatedView) {
          viewToggleBtn.textContent = "Annotated View";
          viewToggleBtn.classList.add("active");
          this.svg.style.display = "block";
          if (this.badgesContainer) this.badgesContainer.style.display = "block";
        } else {
          viewToggleBtn.textContent = "Original Screenshot";
          viewToggleBtn.classList.remove("active");
          this.svg.style.display = "none";
          if (this.badgesContainer) this.badgesContainer.style.display = "none";
          this.hideTooltip(true);
        }
      });
    }

    // Dismiss pinned tooltip when clicking stage background
    if (this.stage) {
      this.stage.addEventListener("click", (e) => {
        if (!e.target.closest(".svg-bbox") &&
            !e.target.closest(".bbox-pill-badge") &&
            !e.target.closest(".inspector-floating-tooltip")) {
          this.pinnedIndicatorIndex = null;
          this.clearHighlight();
        }
      });
    }
  }

  loadScan(scanData) {
    this.rawUrl = scanData.raw_image_url;
    this.annotatedUrl = scanData.annotated_image_url;
    // Always use the raw screenshot as the base image for interactive visual inspection
    // so the original text is 100% sharp and never obscured by rasterization.
    const baseUrl = this.rawUrl || this.annotatedUrl || "";
    // Only same-origin API paths are ever loaded into the inspector
    this.img.src = baseUrl.startsWith("/api/v1/scan/") ? baseUrl : "";
    this.isAnnotatedView = true;
    this.pinnedIndicatorIndex = null;
    this.resetZoom();

    const viewToggleBtn = document.getElementById("viewToggleBtn");
    if (viewToggleBtn) {
      viewToggleBtn.textContent = "Annotated View";
      viewToggleBtn.classList.add("active");
    }
    if (this.svg) this.svg.style.display = "block";
    if (this.badgesContainer) this.badgesContainer.style.display = "block";

    const assessment = scanData.risk_assessment || {};
    this.indicators = assessment.indicators || [];

    this.renderSvgBoundingBoxes();
  }

  /** Zooms by resizing the picture (not with a CSS transform), so every corner can be scrolled to. */
  zoom(delta) {
    const previous = this.zoomScale;
    if (previous === 1.0) this.baseWidth = this.img.clientWidth;
    if (!this.baseWidth) return;
    this.zoomScale = Math.round(Math.max(this.minZoom, Math.min(this.maxZoom, previous + delta)) * 10) / 10;
    if (this.zoomScale === 1.0) {
      this.resetZoom();
      return;
    }
    const view = this.viewport;
    const centerX = view ? (view.scrollLeft + view.clientWidth / 2) / view.scrollWidth : 0.5;
    const centerY = view ? (view.scrollTop + view.clientHeight / 2) / view.scrollHeight : 0.5;
    this.img.style.maxWidth = "none";
    this.img.style.maxHeight = "none";
    this.img.style.width = `${this.baseWidth * this.zoomScale}px`;
    if (view) {
      view.scrollLeft = centerX * view.scrollWidth - view.clientWidth / 2;
      view.scrollTop = centerY * view.scrollHeight - view.clientHeight / 2;
      view.classList.toggle("pannable", this.zoomScale > 1.0);
    }
  }

  resetZoom() {
    this.zoomScale = 1.0;
    this.img.style.maxWidth = "";
    this.img.style.maxHeight = "";
    this.img.style.width = "";
    if (this.viewport) this.viewport.classList.remove("pannable");
  }

  /** Ctrl + mouse wheel (or a touchpad pinch) zooms; dragging moves a zoomed-in picture. */
  initPanAndWheel() {
    const view = this.viewport;
    if (!view) return;
    view.addEventListener("wheel", (e) => {
      if (!e.ctrlKey || this.stage.style.display === "none") return;
      e.preventDefault();
      this.zoom(e.deltaY < 0 ? 0.2 : -0.2);
    }, { passive: false });

    let drag = null;
    view.addEventListener("mousedown", (e) => {
      if (e.button !== 0 || this.zoomScale <= 1.0) return;
      drag = { x: e.clientX, y: e.clientY, left: view.scrollLeft, top: view.scrollTop };
      e.preventDefault();
    });
    window.addEventListener("mousemove", (e) => {
      if (!drag) return;
      view.scrollLeft = drag.left - (e.clientX - drag.x);
      view.scrollTop = drag.top - (e.clientY - drag.y);
    });
    window.addEventListener("mouseup", () => { drag = null; });
  }

  /** Findings about the same spot (several problems with one link) share one frame. */
  groupByBox() {
    const groups = new Map();
    this.indicators.forEach((ind, idx) => {
      if (!ind.box) return;
      const key = ["xmin", "ymin", "xmax", "ymax"].map(k => Number(ind.box[k]).toFixed(3)).join("|");
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(idx);
    });
    return [...groups.values()];
  }

  renderSvgBoundingBoxes() {
    this.svg.innerHTML = "";
    if (this.badgesContainer) this.badgesContainer.innerHTML = "";
    this.hideTooltip(true);
    let highlighted = 0;

    this.groupByBox().forEach(indices => {
      const weightOf = i => Number(this.indicators[i].weight_applied || this.indicators[i].weight) || 0;
      // The most serious finding of the group decides colour, title and the card that is opened
      const idx = indices.reduce((best, i) => (weightOf(i) > weightOf(best) ? i : best), indices[0]);
      const ind = this.indicators[idx];
      const box = ind.box;
      const numbers = `[${indices.map(i => i + 1).join(",")}]`; // same numbers as the finding cards
      highlighted += indices.length;

      // Coordinates in percentage (0 to 100), padded slightly so the line does not cut into glyphs
      const pad = 0.35;
      const x = Math.max(0, (box.xmin * 100) - pad);
      const y = Math.max(0, (box.ymin * 100) - pad);
      const w = Math.min(100 - x, Math.max(2, ((box.xmax - box.xmin) * 100) + (pad * 2)));
      const h = Math.min(100 - y, Math.max(1.8, ((box.ymax - box.ymin) * 100) + (pad * 2)));

      const weight = weightOf(idx);
      let tierClass = "tier-medium";
      if (weight >= 25) {
        tierClass = "tier-critical";
      } else if (weight >= 15) {
        tierClass = "tier-high";
      } else if (weight === 0) {
        tierClass = "tier-low";
      }

      // 1. Thin non-scaling SVG Bounding Rectangle (reachable with Tab, opened with Enter / Space)
      const rect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
      rect.setAttribute("x", `${x}%`);
      rect.setAttribute("y", `${y}%`);
      rect.setAttribute("width", `${w}%`);
      rect.setAttribute("height", `${h}%`);
      rect.setAttribute("rx", "0.6");
      rect.setAttribute("ry", "0.6");
      rect.setAttribute("vector-effect", "non-scaling-stroke");
      rect.setAttribute("class", `svg-bbox ${tierClass}`);
      rect.setAttribute("data-indices", indices.join(","));
      rect.setAttribute("tabindex", "0");
      rect.setAttribute("role", "button");
      rect.setAttribute("aria-label", `Finding ${numbers}: ${ind.title || ""}`);

      // 2. Numbered Pill Badge
      const targets = [rect];
      if (this.badgesContainer) {
        const badge = document.createElement("div");
        // Beside the frame when there is a margin, otherwise above or below it
        const place = x > 9 ? "left" : (y > 4 ? "above" : "below");
        badge.className = `bbox-pill-badge ${tierClass} ${place}`;
        badge.setAttribute("data-indices", indices.join(","));
        badge.style.left = `${x}%`;
        badge.style.top = `${place === "below" ? y + h : y}%`;

        badge.textContent = numbers;
        this.badgesContainer.appendChild(badge);
        targets.push(badge);
      }

      targets.forEach(el => {
        el.addEventListener("mouseenter", () => this.highlightItem(idx));
        el.addEventListener("mouseleave", () => this.clearHighlight());
        el.addEventListener("click", (e) => {
          e.stopPropagation();
          this.selectItem(idx);
        });
      });
      rect.addEventListener("focus", () => this.highlightItem(idx));
      rect.addEventListener("blur", () => this.clearHighlight());
      rect.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          this.selectItem(idx);
        }
      });

      this.svg.appendChild(rect);
    });

    const countBadge = document.getElementById("indicatorCountBadge");
    if (countBadge) {
      countBadge.textContent = `${highlighted} Finding${highlighted === 1 ? "" : "s"} Highlighted`;
    }
  }

  /** Marks or unmarks every frame and badge that belongs to a finding. */
  markFrames(index) {
    const frames = [
      ...this.svg.querySelectorAll(".svg-bbox"),
      ...(this.badgesContainer ? this.badgesContainer.querySelectorAll(".bbox-pill-badge") : [])
    ];
    frames.forEach(f => {
      const own = (f.getAttribute("data-indices") || "").split(",").includes(String(index));
      f.classList.toggle("active", own);
    });
  }

  showTooltip(index) {
    if (!this.tooltip || index < 0 || index >= this.indicators.length) return;
    const ind = this.indicators[index];
    // A finding without a position (about the whole message) has nothing to point at
    if (!ind || !ind.box) {
      this.tooltip.style.display = "none";
      return;
    }

    const weight = Number(ind.weight_applied || ind.weight) || 0;
    let tierClass = "tier-medium";
    let tierLabel = "Medium Threat";
    if (weight >= 25) {
      tierClass = "tier-critical";
      tierLabel = "Critical Threat";
    } else if (weight >= 15) {
      tierClass = "tier-high";
      tierLabel = "High Threat";
    } else if (weight === 0) {
      tierClass = "tier-low";
      tierLabel = "Advisory";
    }

    const reason = ind.layman_explanation || ind.explanation || "Identified as a suspicious pattern.";

    // Static skeleton only; untrusted text is filled in with textContent below
    this.tooltip.innerHTML = `
      <div class="tooltip-top-row">
        <span class="tooltip-tag ${tierClass}">[${index + 1}] ${tierLabel}</span>
        <span class="tooltip-weight">${weight > 0 ? `+${weight} Risk` : "Info"}</span>
      </div>
      <div class="tooltip-headline"></div>
      <div class="tooltip-reason-box">
        <div class="tooltip-reason-label">REASON:</div>
        <div class="tooltip-reason-body"></div>
      </div>
      <div class="tooltip-footer-hint">💡 Click to inspect card in findings list</div>
    `;
    this.tooltip.querySelector(".tooltip-headline").textContent = ind.title || "";
    this.tooltip.querySelector(".tooltip-reason-body").textContent = reason;

    this.tooltip.style.display = "block";

    if (ind.box && this.stage) {
      const box = ind.box;
      const stageW = this.stage.offsetWidth || 600;
      const stageH = this.stage.offsetHeight || 500;

      const boxCenterX = ((box.xmin + box.xmax) / 2) * stageW;
      const tooltipW = 270;
      let left = Math.max(10, Math.min(stageW - tooltipW - 10, boxCenterX - (tooltipW / 2)));

      const boxTopY = box.ymin * stageH;
      const boxBottomY = box.ymax * stageH;
      let top;
      if (boxTopY > 150) {
        top = boxTopY - 145;
      } else {
        top = boxBottomY + 10;
      }
      top = Math.max(10, Math.min(stageH - 120, top));

      this.tooltip.style.left = `${left}px`;
      this.tooltip.style.top = `${top}px`;
    }
  }

  hideTooltip(force = false) {
    if (this.tooltip && (force || this.pinnedIndicatorIndex === null)) {
      this.tooltip.style.display = "none";
    }
  }

  highlightItem(index) {
    this.activeIndicatorIndex = index;

    this.markFrames(index);

    // Highlight finding card on the right
    const cards = document.querySelectorAll(".finding-card");
    cards.forEach((c, idx) => {
      if (idx === index) {
        c.classList.add("active");
      } else {
        c.classList.remove("active");
      }
    });

    this.showTooltip(index);
  }

  clearHighlight() {
    if (this.pinnedIndicatorIndex !== null) return;
    this.activeIndicatorIndex = null;
    this.markFrames(null);
    const cards = document.querySelectorAll(".finding-card");
    cards.forEach(c => c.classList.remove("active"));
    this.hideTooltip();
  }

  selectItem(index) {
    this.pinnedIndicatorIndex = index;
    this.highlightItem(index);
    this.scrollToCard(index);
  }

  scrollToCard(index) {
    const card = document.getElementById(`finding-card-${index}`);
    if (card) {
      card.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  }
}
