/* TRACELINE Frontend Application — Zero innerHTML, Strict textContent Escaping */
(function () {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";

  const state = {
    csrfToken: "",
    activeTab: "overview",
    overview: null,
    detections: [],
    timeline: {
      page: 1,
      pageSize: 100,
      q: "",
      sourceType: "",
      severity: "",
      start: "",
      end: "",
      hideNoise: true,
      bookmarkedOnly: false,
      eventIds: [],
    },
    selectedEvent: null,
    searchDebounce: null,
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function svgEl(tag, attrs) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        node.setAttribute(k, String(v));
      }
    }
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function showToast(msg) {
    const toast = document.getElementById("toast");
    toast.textContent = msg;
    toast.classList.remove("hidden");
    window.clearTimeout(showToast._timer);
    showToast._timer = window.setTimeout(() => {
      toast.classList.add("hidden");
    }, 3200);
  }

  function sevBadgeClass(sev) {
    const s = String(sev || "INFO").toUpperCase();
    if (s === "CRITICAL" || s === "MODIFIED" || s === "MISSING" || s === "TAMPERED") {
      return "badge badge-critical";
    }
    if (s === "HIGH") return "badge badge-high";
    if (s === "MEDIUM") return "badge badge-medium";
    if (s === "LOW" || s === "VERIFIED" || s === "VALID") return "badge badge-verified";
    return "badge badge-info";
  }

  async function apiGet(path) {
    const resp = await fetch(path, { credentials: "same-origin" });
    if (!resp.ok) {
      const errData = await resp.json().catch(() => ({}));
      throw new Error(errData.error || `HTTP ${resp.status}`);
    }
    return resp.json();
  }

  async function apiMutate(method, path, payload) {
    if (!state.csrfToken) {
      const sess = await apiGet("/api/session");
      state.csrfToken = sess.csrf_token || "";
    }
    const resp = await fetch(path, {
      method,
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": state.csrfToken,
      },
      body: payload !== undefined ? JSON.stringify(payload) : undefined,
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || `HTTP ${resp.status}`);
    }
    return data;
  }

  // ------------------------------------------------------------------
  // Navigation
  // ------------------------------------------------------------------
  function switchTab(tabName) {
    state.activeTab = tabName;
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tabName);
    });
    document.getElementById("view-overview").classList.toggle("hidden", tabName !== "overview");
    document.getElementById("view-timeline").classList.toggle("hidden", tabName !== "timeline");
    document.getElementById("view-custody").classList.toggle("hidden", tabName !== "custody");

    if (tabName === "timeline") {
      loadTimeline();
    } else if (tabName === "custody") {
      loadCustody();
    } else if (tabName === "overview") {
      loadOverview();
      loadDetections();
    }
  }

  // ------------------------------------------------------------------
  // Overview & Charts
  // ------------------------------------------------------------------
  async function loadOverview() {
    const data = await apiGet("/api/overview");
    state.overview = data;
    if (data.csrf_token) state.csrfToken = data.csrf_token;

    if (data.case) {
      document.getElementById("hdr-case-number").textContent = data.case.case_number;
      document.getElementById("hdr-case-title").textContent = data.case.title;
      document.getElementById("hdr-investigator").textContent = "Analyst: " + data.case.investigator;
    }

    const intStatus = data.integrity_summary ? data.integrity_summary.overall_status : "EMPTY";
    const hdrInt = document.getElementById("hdr-integrity-pill");
    hdrInt.className = sevBadgeClass(intStatus);
    hdrInt.textContent = "EVIDENCE: " + intStatus;

    const chainValid = data.audit_chain ? data.audit_chain.valid : false;
    const hdrAudit = document.getElementById("hdr-audit-pill");
    hdrAudit.className = sevBadgeClass(chainValid ? "VERIFIED" : "TAMPERED");
    hdrAudit.textContent = "AUDIT CHAIN: " + (chainValid ? "VERIFIED" : "TAMPERED");

    document.getElementById("hdr-noise-summary").textContent =
      `Noise Suppressed: ${data.noise_events}/${data.total_events} (${data.noise_reduction_pct}%)`;

    document.getElementById("tab-count-detections").textContent = String(data.detection_count);
    document.getElementById("tab-count-events").textContent = String(data.total_events);
    document.getElementById("tab-count-custody").textContent = String(data.evidence_count);

    document.getElementById("kpi-total-events").textContent = String(data.total_events);
    document.getElementById("kpi-signal-events").textContent = String(data.signal_events);
    document.getElementById("kpi-noise-pct").textContent = `${data.noise_reduction_pct}%`;
    document.getElementById("kpi-noise-count").textContent = `${data.noise_events} tagged non-destructively`;
    document.getElementById("kpi-detections").textContent = String(data.detection_count);

    const sevs = data.detection_severities || {};
    document.getElementById("kpi-det-breakdown").textContent =
      `${sevs.CRITICAL || 0} Critical / ${sevs.HIGH || 0} High / ${sevs.MEDIUM || 0} Med`;
    document.getElementById("kpi-bookmarks").textContent = String(data.bookmark_count);
    document.getElementById("kpi-custody-status").textContent = intStatus;
    document.getElementById("kpi-custody-sub").textContent =
      `${data.evidence_count} files (${data.integrity_summary.verified} verified)`;
    document.getElementById("tl-noise-pct-pill").textContent = `(${data.noise_reduction_pct}%)`;

    renderHistogram(data.hourly_buckets || []);
    renderSourceBreakdown(data.source_breakdown || [], data.total_events || 0);
  }

  function renderHistogram(buckets) {
    const svg = document.getElementById("svg-histogram");
    const tooltip = document.getElementById("histogram-tooltip");
    clearNode(svg);

    const width = 760;
    const height = 185;
    const padL = 36;
    const padR = 14;
    const padT = 14;
    const padB = 34;
    const plotW = width - padL - padR;
    const plotH = height - padT - padB;

    if (!buckets.length) {
      const msg = svgEl("text", { x: width / 2, y: height / 2, "text-anchor": "middle", class: "svg-axis-text" });
      msg.textContent = "No events in case database";
      svg.appendChild(msg);
      return;
    }

    const maxVal = Math.max(1, ...buckets.map((b) => b.total));
    for (let i = 0; i <= 3; i++) {
      const y = padT + (plotH * i) / 3;
      const val = Math.round(maxVal * (1 - i / 3));
      svg.appendChild(svgEl("line", { x1: padL, y1: y, x2: width - padR, y2: y, class: "svg-grid-line" }));
      const lbl = svgEl("text", { x: padL - 6, y: y + 3, "text-anchor": "end", class: "svg-axis-text" });
      lbl.textContent = String(val);
      svg.appendChild(lbl);
    }

    const step = plotW / buckets.length;
    const barW = Math.max(14, Math.min(54, step * 0.62));

    buckets.forEach((b, idx) => {
      const x = padL + idx * step + (step - barW) / 2;
      const noiseH = (b.noise / maxVal) * plotH;
      const sigH = (b.signal / maxVal) * plotH;
      const ySignal = padT + plotH - sigH - noiseH;
      const yNoise = padT + plotH - noiseH;

      const sigRect = svgEl("rect", {
        x: x.toFixed(1),
        y: ySignal.toFixed(1),
        width: barW.toFixed(1),
        height: Math.max(0, sigH).toFixed(1),
        rx: "2",
        class: "svg-bar-signal",
      });
      const noiseRect = svgEl("rect", {
        x: x.toFixed(1),
        y: yNoise.toFixed(1),
        width: barW.toFixed(1),
        height: Math.max(0, noiseH).toFixed(1),
        rx: "2",
        class: "svg-bar-noise",
      });

      const onHover = () => {
        tooltip.textContent = `${b.hour} | Total: ${b.total} | Signal: ${b.signal} | Noise: ${b.noise} (click to filter)`;
      };
      const onClick = () => {
        const prefix = b.hour.slice(0, 13);
        state.timeline.start = `${prefix}:00:00.000000Z`;
        state.timeline.end = `${prefix}:59:59.999999Z`;
        state.timeline.eventIds = [];
        state.timeline.page = 1;
        document.getElementById("tl-start").value = state.timeline.start;
        document.getElementById("tl-end").value = state.timeline.end;
        switchTab("timeline");
      };

      sigRect.addEventListener("mouseenter", onHover);
      noiseRect.addEventListener("mouseenter", onHover);
      sigRect.addEventListener("click", onClick);
      noiseRect.addEventListener("click", onClick);

      svg.appendChild(noiseRect);
      svg.appendChild(sigRect);

      const hourLabel = b.hour.slice(11, 16) + "Z";
      const xTxt = svgEl("text", {
        x: (x + barW / 2).toFixed(1),
        y: height - 10,
        "text-anchor": "middle",
        class: "svg-axis-text",
      });
      xTxt.textContent = hourLabel;
      svg.appendChild(xTxt);
    });
  }

  function renderSourceBreakdown(sources, totalEvents) {
    const barSvg = document.getElementById("svg-source-bar");
    const legend = document.getElementById("source-legend");
    clearNode(barSvg);
    clearNode(legend);

    if (!sources.length || totalEvents === 0) {
      legend.appendChild(el("div", "muted", "No source artifacts ingested yet."));
      return;
    }

    let cursorX = 0;
    const totalW = 400;

    sources.forEach((src) => {
      const segW = (src.total / totalEvents) * totalW;
      const fillClass = "svg-fill-" + src.source_type;
      const rect = svgEl("rect", {
        x: cursorX.toFixed(2),
        y: 2,
        width: Math.max(2, segW).toFixed(2),
        height: 18,
        class: fillClass,
      });
      barSvg.appendChild(rect);
      cursorX += segW;

      const row = el("div", "source-row");
      const left = el("div", "source-row-left");
      left.appendChild(el("span", "swatch swatch-" + src.source_type));
      left.appendChild(el("span", "mono", src.source_type));
      const right = el("span", "mono muted", `${src.signal} sig / ${src.total} total`);
      row.appendChild(left);
      row.appendChild(right);
      row.addEventListener("click", () => {
        state.timeline.sourceType = src.source_type;
        state.timeline.eventIds = [];
        state.timeline.page = 1;
        document.getElementById("tl-source").value = src.source_type;
        switchTab("timeline");
      });
      legend.appendChild(row);
    });
  }

  // ------------------------------------------------------------------
  // Detections
  // ------------------------------------------------------------------
  async function loadDetections() {
    const data = await apiGet("/api/detections");
    state.detections = data.detections || [];
    const list = document.getElementById("detections-list");
    const sub = document.getElementById("detections-summary-sub");
    clearNode(list);
    sub.textContent = `${state.detections.length} attack chains detected`;

    if (!state.detections.length) {
      list.appendChild(el("div", "muted", "No correlated multi-stage attack chains triggered."));
      return;
    }

    state.detections.forEach((det, idx) => {
      const card = el("div", "detection-card");
      const header = el("div", "detection-header");
      const left = el("div", "detection-left");
      left.appendChild(el("span", sevBadgeClass(det.severity), det.severity));
      left.appendChild(el("span", "detection-rule-id mono", det.rule_id));
      left.appendChild(el("span", "detection-title", det.rule_name));
      left.appendChild(el("span", "detection-mitre mono", `${det.mitre_id} · ${det.mitre_tactic}`));

      const right = el("div", "detection-right");
      right.appendChild(el("span", "mono muted", `${(det.matched_events || []).length} events`));
      const jumpBtn = el("button", "btn btn-sm btn-primary", "Jump to Timeline");
      jumpBtn.type = "button";
      jumpBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        state.timeline.eventIds = det.matched_event_ids || [];
        state.timeline.page = 1;
        state.timeline.q = "";
        state.timeline.sourceType = "";
        state.timeline.severity = "";
        state.timeline.start = "";
        state.timeline.end = "";
        document.getElementById("tl-search").value = "";
        document.getElementById("tl-source").value = "";
        document.getElementById("tl-severity").value = "";
        document.getElementById("tl-start").value = "";
        document.getElementById("tl-end").value = "";
        switchTab("timeline");
      });
      right.appendChild(jumpBtn);

      header.appendChild(left);
      header.appendChild(right);

      const body = el("div", idx === 0 ? "detection-body" : "detection-body hidden");
      body.appendChild(el("p", "detection-desc", det.description));
      const metaBar = el("div", "detection-meta-bar mono");
      metaBar.appendChild(el("span", "", `Window: ${det.window_start} -> ${det.window_end}`));
      body.appendChild(metaBar);

      const wrap = el("div", "table-wrap");
      const tbl = el("table", "data-table");
      const thead = el("thead");
      const htr = el("tr");
      ["UTC Timestamp", "Source", "Actor", "Action", "Target"].forEach((col) => {
        htr.appendChild(el("th", "", col));
      });
      thead.appendChild(htr);
      tbl.appendChild(thead);

      const tbody = el("tbody");
      (det.matched_events || []).forEach((ev) => {
        const tr = el("tr");
        tr.appendChild(el("td", "mono", ev.timestamp_utc));
        tr.appendChild(el("td", "mono", ev.source_type));
        tr.appendChild(el("td", "mono", ev.actor));
        tr.appendChild(el("td", "mono", ev.action));
        tr.appendChild(el("td", "mono cell-target", ev.target));
        tr.addEventListener("click", () => openDrawer(ev));
        tbody.appendChild(tr);
      });
      tbl.appendChild(tbody);
      wrap.appendChild(tbl);
      body.appendChild(wrap);

      header.addEventListener("click", () => {
        body.classList.toggle("hidden");
      });

      card.appendChild(header);
      card.appendChild(body);
      list.appendChild(card);
    });
  }

  // ------------------------------------------------------------------
  // Unified Timeline
  // ------------------------------------------------------------------
  async function loadTimeline() {
    const params = new URLSearchParams();
    params.set("page", String(state.timeline.page));
    params.set("page_size", String(state.timeline.pageSize));
    params.set("hide_noise", state.timeline.hideNoise ? "1" : "0");
    if (state.timeline.q) params.set("q", state.timeline.q);
    if (state.timeline.sourceType) params.set("source_type", state.timeline.sourceType);
    if (state.timeline.severity) params.set("severity", state.timeline.severity);
    if (state.timeline.start) params.set("start", state.timeline.start);
    if (state.timeline.end) params.set("end", state.timeline.end);
    if (state.timeline.bookmarkedOnly) params.set("bookmarked_only", "1");
    if (state.timeline.eventIds.length) {
      params.set("event_ids", state.timeline.eventIds.join(","));
    }

    document.getElementById("tl-event-ids-badge").classList.toggle(
      "hidden",
      state.timeline.eventIds.length === 0
    );
    document.getElementById("tl-hide-noise").classList.toggle("active", state.timeline.hideNoise);
    document.getElementById("tl-bookmarked-only").classList.toggle("active", state.timeline.bookmarkedOnly);

    const data = await apiGet("/api/timeline?" + params.toString());
    document.getElementById("tl-noise-pct-pill").textContent = `(${data.noise_reduction_pct}%)`;

    const tbody = document.getElementById("tl-tbody");
    clearNode(tbody);

    if (!data.items || !data.items.length) {
      const tr = el("tr");
      const td = el("td", "muted", "No matching events for current filters.");
      td.colSpan = 7;
      tr.appendChild(td);
      tbody.appendChild(tr);
    } else {
      data.items.forEach((ev) => {
        const tr = el("tr");
        if (ev.is_noise === 1) tr.classList.add("row-noise");
        if (state.selectedEvent && state.selectedEvent.id === ev.id) {
          tr.classList.add("row-selected");
        }
        tr.appendChild(el("td", "mono", ev.timestamp_utc));
        tr.appendChild(el("td", "mono", ev.source_type));

        const sevTd = el("td");
        sevTd.appendChild(el("span", sevBadgeClass(ev.severity_hint), ev.severity_hint));
        tr.appendChild(sevTd);

        tr.appendChild(el("td", "mono", ev.actor));
        tr.appendChild(el("td", "mono", ev.action));
        tr.appendChild(el("td", "mono cell-target", ev.target));

        const statusTd = el("td");
        if (ev.is_noise === 1) {
          statusTd.appendChild(el("span", "badge badge-info", "NOISE " + (ev.noise_rule_id || "")));
        }
        if (ev.bookmarks && ev.bookmarks.length) {
          ev.bookmarks.forEach((bm) => {
            statusTd.appendChild(el("span", "badge badge-tag", bm.tag));
          });
        }
        tr.appendChild(statusTd);

        tr.addEventListener("click", () => openDrawer(ev));
        tbody.appendChild(tr);
      });
    }

    document.getElementById("tl-page-info").textContent =
      `Showing ${data.items.length} of ${data.total} matched (${data.total_case_events} total in DB, ${data.total_noise_events} noise)`;
    document.getElementById("tl-page-num").textContent = `Page ${data.page} / ${data.total_pages}`;
    document.getElementById("tl-prev").disabled = data.page <= 1;
    document.getElementById("tl-next").disabled = data.page >= data.total_pages;
  }

  // ------------------------------------------------------------------
  // Event Inspector Drawer & Bookmarks
  // ------------------------------------------------------------------
  async function openDrawer(ev) {
    // Refresh from API to ensure latest bookmarks & evidence filename
    const detail = await apiGet(`/api/events/${ev.id}`);
    state.selectedEvent = detail;

    document.getElementById("drawer-title").textContent = `Event #${detail.id} — ${detail.source_type}`;
    const kv = document.getElementById("drawer-kv");
    clearNode(kv);

    const fields = [
      ["UTC Timestamp", detail.timestamp_utc],
      ["Source Type", detail.source_type],
      ["Evidence File", detail.evidence_filename || `#${detail.evidence_id}`],
      ["Actor", detail.actor],
      ["Action", detail.action],
      ["Severity", detail.severity_hint],
      ["Noise Status", detail.is_noise ? `NOISE (${detail.noise_rule_id || "allowlist"})` : "SIGNAL"],
      ["Target", detail.target],
    ];
    fields.forEach(([k, v]) => {
      kv.appendChild(el("div", "kv-key", k));
      kv.appendChild(el("div", "kv-val mono", v));
    });

    const rawPre = document.getElementById("drawer-raw-json");
    try {
      const parsed = JSON.parse(detail.raw_json);
      rawPre.textContent = JSON.stringify(parsed, null, 2);
    } catch (_) {
      rawPre.textContent = detail.raw_json;
    }

    renderDrawerBookmarks(detail.bookmarks || []);

    document.getElementById("drawer-backdrop").classList.remove("hidden");
    document.getElementById("event-drawer").classList.remove("hidden");
  }

  function renderDrawerBookmarks(bookmarks) {
    const bmList = document.getElementById("drawer-bookmarks-list");
    clearNode(bmList);
    if (!bookmarks.length) {
      bmList.appendChild(el("div", "muted", "No bookmarks attached to this event."));
      return;
    }
    bookmarks.forEach((bm) => {
      const item = el("div", "bookmark-item");
      const info = el("div");
      info.appendChild(el("span", "badge badge-tag", bm.tag));
      if (bm.analyst_note) {
        info.appendChild(el("div", "", bm.analyst_note));
      }
      info.appendChild(el("div", "muted mono", bm.created_at));
      const delBtn = el("button", "btn btn-sm btn-danger", "Delete");
      delBtn.type = "button";
      delBtn.addEventListener("click", async () => {
        try {
          await apiMutate("DELETE", `/api/bookmarks/${bm.id}`);
          showToast(`Removed bookmark #${bm.id}`);
          await openDrawer(state.selectedEvent);
          await loadOverview();
          if (state.activeTab === "timeline") await loadTimeline();
        } catch (err) {
          showToast(`Delete failed: ${err.message}`);
        }
      });
      item.appendChild(info);
      item.appendChild(delBtn);
      bmList.appendChild(item);
    });
  }

  function closeDrawer() {
    document.getElementById("drawer-backdrop").classList.add("hidden");
    document.getElementById("event-drawer").classList.add("hidden");
  }

  // ------------------------------------------------------------------
  // Chain of Custody & Audit
  // ------------------------------------------------------------------
  async function loadCustody() {
    const data = await apiGet("/api/custody");
    renderCustodyData(data);
  }

  function renderCustodyData(data) {
    const chain = data.audit_chain || {};
    const banner = document.getElementById("custody-chain-banner");
    banner.classList.remove("valid", "tampered");
    banner.classList.add(chain.valid ? "valid" : "tampered");

    document.getElementById("custody-chain-title").textContent = chain.valid
      ? `HASH CHAIN VERIFIED (${chain.verified_entries}/${chain.total_entries} audit entries valid)`
      : `TAMPERING DETECTED: ${chain.error || "Chain verification failed"}`;
    document.getElementById("custody-chain-sub").textContent = `Head SHA-256: ${chain.head_hash || ""}`;

    const files = data.evidence_files || [];
    document.getElementById("custody-files-sub").textContent =
      `${files.length} files (${(data.integrity_summary || {}).overall_status || ""})`;

    const fTbody = document.getElementById("custody-files-tbody");
    clearNode(fTbody);
    files.forEach((f) => {
      const tr = el("tr");
      tr.appendChild(el("td", "mono", f.filename));
      tr.appendChild(el("td", "mono", f.parser_used));
      tr.appendChild(el("td", "mono", `${f.file_size} B`));
      tr.appendChild(el("td", "mono", String(f.event_count)));
      tr.appendChild(el("td", "mono cell-hash", f.sha256_hash));
      const statusTd = el("td");
      statusTd.appendChild(el("span", sevBadgeClass(f.integrity_status), f.integrity_status));
      tr.appendChild(statusTd);
      tr.appendChild(el("td", "mono", f.ingested_at));
      tr.appendChild(el("td", "mono cell-target", f.source_path));
      fTbody.appendChild(tr);
    });

    const auditEntries = data.audit_trail || [];
    document.getElementById("custody-audit-sub").textContent = `${auditEntries.length} chain entries`;
    const aTbody = document.getElementById("custody-audit-tbody");
    clearNode(aTbody);
    auditEntries.forEach((a) => {
      const tr = el("tr");
      tr.appendChild(el("td", "mono", String(a.id)));
      tr.appendChild(el("td", "mono", a.timestamp_utc));
      tr.appendChild(el("td", "mono", a.action));
      tr.appendChild(el("td", "mono cell-target", a.details));
      tr.appendChild(el("td", "mono cell-hash", a.prev_hash));
      tr.appendChild(el("td", "mono cell-hash", a.entry_hash));
      aTbody.appendChild(tr);
    });
  }

  // ------------------------------------------------------------------
  // Event Listeners
  // ------------------------------------------------------------------
  function bindEvents() {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    const searchInput = document.getElementById("tl-search");
    searchInput.addEventListener("input", () => {
      window.clearTimeout(state.searchDebounce);
      state.searchDebounce = window.setTimeout(() => {
        state.timeline.q = searchInput.value;
        state.timeline.page = 1;
        loadTimeline();
      }, 180);
    });

    document.getElementById("tl-source").addEventListener("change", (e) => {
      state.timeline.sourceType = e.target.value;
      state.timeline.page = 1;
      loadTimeline();
    });

    document.getElementById("tl-severity").addEventListener("change", (e) => {
      state.timeline.severity = e.target.value;
      state.timeline.page = 1;
      loadTimeline();
    });

    document.getElementById("tl-start").addEventListener("change", (e) => {
      state.timeline.start = e.target.value.trim();
      state.timeline.page = 1;
      loadTimeline();
    });

    document.getElementById("tl-end").addEventListener("change", (e) => {
      state.timeline.end = e.target.value.trim();
      state.timeline.page = 1;
      loadTimeline();
    });

    document.getElementById("tl-hide-noise").addEventListener("click", () => {
      state.timeline.hideNoise = !state.timeline.hideNoise;
      state.timeline.page = 1;
      loadTimeline();
    });

    document.getElementById("tl-bookmarked-only").addEventListener("click", () => {
      state.timeline.bookmarkedOnly = !state.timeline.bookmarkedOnly;
      state.timeline.page = 1;
      loadTimeline();
    });

    document.getElementById("tl-clear-filters").addEventListener("click", () => {
      state.timeline = {
        page: 1,
        pageSize: 100,
        q: "",
        sourceType: "",
        severity: "",
        start: "",
        end: "",
        hideNoise: true,
        bookmarkedOnly: false,
        eventIds: [],
      };
      document.getElementById("tl-search").value = "";
      document.getElementById("tl-source").value = "";
      document.getElementById("tl-severity").value = "";
      document.getElementById("tl-start").value = "";
      document.getElementById("tl-end").value = "";
      loadTimeline();
    });

    document.getElementById("tl-prev").addEventListener("click", () => {
      if (state.timeline.page > 1) {
        state.timeline.page -= 1;
        loadTimeline();
      }
    });

    document.getElementById("tl-next").addEventListener("click", () => {
      state.timeline.page += 1;
      loadTimeline();
    });

    document.getElementById("drawer-close").addEventListener("click", closeDrawer);
    document.getElementById("drawer-backdrop").addEventListener("click", closeDrawer);

    document.getElementById("bookmark-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!state.selectedEvent) return;
      const tag = document.getElementById("bm-tag").value;
      const note = document.getElementById("bm-note").value;
      try {
        await apiMutate("POST", "/api/bookmarks", {
          event_id: state.selectedEvent.id,
          tag,
          analyst_note: note,
        });
        document.getElementById("bm-note").value = "";
        showToast("Bookmark saved & recorded in audit chain");
        await openDrawer(state.selectedEvent);
        await loadOverview();
        if (state.activeTab === "timeline") await loadTimeline();
      } catch (err) {
        showToast(`Bookmark error: ${err.message}`);
      }
    });

    document.getElementById("btn-reverify").addEventListener("click", async () => {
      try {
        const res = await apiMutate("POST", "/api/verify", {});
        renderCustodyData(res);
        await loadOverview();
        showToast(`Integrity re-verified: ${res.integrity_summary.overall_status}`);
      } catch (err) {
        showToast(`Verification failed: ${err.message}`);
      }
    });
  }

  async function init() {
    bindEvents();
    try {
      await loadOverview();
      await loadDetections();
    } catch (err) {
      showToast(`Failed to load dashboard: ${err.message}`);
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
