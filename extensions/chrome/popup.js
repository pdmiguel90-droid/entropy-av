// SPDX-License-Identifier: GPL-3.0-or-later

(function () {
  // Browser API detection
  const api = typeof browser !== "undefined" && browser.runtime
    ? browser
    : chrome;

  // ─── State ──────────────────────────────────────────────────────────────────
  let results = [];
  let paused = false;

  // ─── DOM refs ────────────────────────────────────────────────────────────────
  const list      = document.getElementById("results-list");
  const empty     = document.getElementById("empty-state");
  const clearBtn  = document.getElementById("clear-btn");
  const optBtn    = document.getElementById("options-btn");
  const pauseLink = document.getElementById("pause-link");
  const badge     = document.getElementById("status-badge");
  const shield    = document.getElementById("shield-icon");

  const statScanned = document.getElementById("stat-scanned");
  const statClean   = document.getElementById("stat-clean");
  const statThreats = document.getElementById("stat-threats");

  // Detail overlay
  const detailOverlay = document.getElementById("detail-overlay");
  const detailBody    = document.getElementById("detail-body");
  const detailClose   = document.getElementById("detail-close");

  // ─── Load data from background ──────────────────────────────────────────────
  function loadData() {
    try {
      api.runtime.sendMessage({ command: "get_results" }, (response) => {
        if (response) {
          results = response.results || [];
          paused  = response.paused || false;
          render();
        }
      });
    } catch (e) {
      setTimeout(loadData, 200);
    }
  }

  // ─── Helpers ─────────────────────────────────────────────────────────────────
  function formatSize(bytes) {
    if (!bytes || bytes <= 0) return "";
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
    return (bytes / (1024 * 1024)).toFixed(1) + " MB";
  }

  function formatTime(isoStr) {
    if (!isoStr) return "";
    try {
      var d = new Date(isoStr);
      return d.toLocaleString();
    } catch (e) { return isoStr; }
  }

  var EVENT_LABELS = {
    download:   "Descarga",
    url_check:  "Verificación de URL",
    phishing:   "Phishing",
    scan:       "Escaneo",
    unknown:    "Desconocido"
  };

  // ─── Render ─────────────────────────────────────────────────────────────────
  function render() {
    // Stats
    const total   = results.length;
    const threats = results.filter(r => r.threat).length;
    const clean   = total - threats;

    statScanned.textContent = total;
    statClean.textContent   = clean;
    statThreats.textContent = threats;

    // Badge
    if (threats > 0) {
      badge.textContent = threats + " amenaza" + (threats > 1 ? "s" : "");
      badge.className = "badge-danger";
      shield.src = "icons/shield_warn.svg";
    } else {
      badge.textContent = paused ? "En pausa" : "Activo";
      badge.className = paused ? "badge-warn" : "badge-safe";
      shield.src = "icons/shield_ok.svg";
    }

    // Pause link
    pauseLink.textContent = paused ? "Reanudar protección" : "Pausar protección";

    // List
    list.innerHTML = "";

    if (total === 0) {
      empty.style.display = "flex";
      list.style.display = "none";
      return;
    }

    empty.style.display = "none";
    list.style.display = "block";

    // Show last 50
    const items = results.slice(-50).reverse();

    for (var i = 0; i < items.length; i++) {
      var item = items[i];
      var rowIdx = i; // index in reversed view

      var row = document.createElement("div");
      row.className = "result-item";
      // Store the absolute index into results array
      row.dataset.resultIndex = results.length - 1 - rowIdx;

      var icon = document.createElement("span");
      icon.className = "result-icon " + (item.threat ? "threat" : "clean");
      icon.textContent = item.threat ? "\u26A0" : "\u2713";
      row.appendChild(icon);

      var info = document.createElement("div");
      info.className = "result-info";

      var path = document.createElement("div");
      path.className = "result-path";
      path.textContent = item.filePath || item.url || "Desconocido";
      info.appendChild(path);

      if (item.threat && item.threatName) {
        var tName = document.createElement("div");
        tName.className = "result-threat";
        tName.textContent = item.threatName;
        info.appendChild(tName);
      }

      row.appendChild(info);

      var time = document.createElement("span");
      time.className = "result-time";
      time.textContent = item.time || "";
      row.appendChild(time);

      var status = document.createElement("span");
      status.className = "result-status " + (item.threat ? "status-threat" : "status-clean");
      status.textContent = item.threat ? "Amenaza" : "Seguro";
      row.appendChild(status);

      // Click → detail overlay
      row.addEventListener("click", (function (idx) {
        return function () { showDetail(idx); };
      })(rowIdx));

      list.appendChild(row);
    }
  }

  // ─── Detail panel ────────────────────────────────────────────────────────────
  function showDetail(rowIdx) {
    api.runtime.sendMessage(
      { command: "get_result_detail", index: rowIdx },
      function (response) {
        if (!response || !response.result) return;
        renderDetail(response.result);
      }
    );
  }

  function renderDetail(item) {
    var html = "";

    // Threat indicator
    html += '<div class="dd-threat-bar' + (item.threat ? ' dd-threat-bar-danger' : ' dd-threat-bar-safe') + '">';
    html += item.threat ? "\u26A0 Amenaza detectada" : "\u2713 Sin amenazas";
    html += '</div>';

    // Key-value table
    var rows = [];

    rows.push({ label: "Tipo", value: EVENT_LABELS[item.eventType] || item.eventType || "—" });

    if (item.filePath) {
      rows.push({ label: "Archivo", value: item.filePath, mono: true });
    }
    if (item.url) {
      rows.push({ label: "URL", value: item.url, mono: true, breakWord: true });
    }
    if (item.threat && item.threatName) {
      rows.push({ label: "Amenaza", value: item.threatName, mono: true });
    }
    if (item.detectionSource) {
      rows.push({ label: "Fuente", value: item.detectionSource });
    }
    if (item.riskScore > 0) {
      rows.push({ label: "Risk Score", value: item.riskScore + "/100" });
    }
    if (item.hash) {
      rows.push({ label: "SHA256", value: item.hash, mono: true, breakWord: true });
    }
    if (item.fileSize > 0) {
      rows.push({ label: "Tamaño", value: formatSize(item.fileSize) });
    }
    if (item.pid > 0) {
      rows.push({ label: "PID", value: String(item.pid) });
    }
    if (item.reasons && item.reasons.length > 0) {
      rows.push({ label: "Razones", value: item.reasons.join("; "), breakWord: true });
    }
    if (item.sources && item.sources.length > 0) {
      rows.push({ label: "Cloud sources", value: item.sources.join(", ") });
    }
    if (item.fullTime) {
      rows.push({ label: "Fecha/Hora", value: formatTime(item.fullTime) });
    } else if (item.time) {
      rows.push({ label: "Hora", value: item.time });
    }

    for (var i = 0; i < rows.length; i++) {
      var r = rows[i];
      var cls = "dd-row" + (r.mono ? " dd-mono" : "") + (r.breakWord ? " dd-break" : "");
      html += '<div class="' + cls + '">';
      html += '<span class="dd-label">' + r.label + '</span>';
      html += '<span class="dd-value">' + escapeHtml(r.value) + '</span>';
      html += '</div>';
    }

    detailBody.innerHTML = html;
    detailOverlay.classList.remove("hidden");
  }

  function escapeHtml(str) {
    if (!str) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // ─── Close detail ────────────────────────────────────────────────────────────
  function closeDetail() {
    detailOverlay.classList.add("hidden");
  }

  detailClose.addEventListener("click", closeDetail);
  detailOverlay.addEventListener("click", function (e) {
    if (e.target === detailOverlay) closeDetail();
  });

  // Escape key closes detail
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") closeDetail();
  });

  // ─── Clear ──────────────────────────────────────────────────────────────────
  clearBtn.addEventListener("click", () => {
    closeDetail();
    try {
      api.runtime.sendMessage({ command: "clear_results" }, () => {
        results = [];
        render();
      });
    } catch (e) {}
  });

  // ─── Options ────────────────────────────────────────────────────────────────
  optBtn.addEventListener("click", () => {
    try {
      api.runtime.openOptionsPage();
    } catch (e) {
      try {
        api.tabs.create({ url: "options.html" });
      } catch (e2) {}
    }
  });

  // ─── Pause / Resume ─────────────────────────────────────────────────────────
  pauseLink.addEventListener("click", (e) => {
    e.preventDefault();
    try {
      api.runtime.sendMessage({ command: "toggle_pause" }, (response) => {
        if (response) {
          paused = response.paused;
          render();
        }
      });
    } catch (e) {}
  });

  // ─── Init ───────────────────────────────────────────────────────────────────
  document.addEventListener("DOMContentLoaded", loadData);
})();
