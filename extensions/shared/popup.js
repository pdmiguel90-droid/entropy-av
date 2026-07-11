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
      // Fallback: maybe background not ready
      setTimeout(loadData, 200);
    }
  }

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

    for (const item of items) {
      const row = document.createElement("div");
      row.className = "result-item";

      const icon = document.createElement("span");
      icon.className = "result-icon " + (item.threat ? "threat" : "clean");
      icon.textContent = item.threat ? "⚠" : "✓";
      row.appendChild(icon);

      const info = document.createElement("div");
      info.className = "result-info";

      const path = document.createElement("div");
      path.className = "result-path";
      path.textContent = item.filePath || item.url || "Desconocido";
      info.appendChild(path);

      if (item.threat && item.threatName) {
        const tName = document.createElement("div");
        tName.className = "result-threat";
        tName.textContent = item.threatName;
        info.appendChild(tName);
      }

      row.appendChild(info);

      const time = document.createElement("span");
      time.className = "result-time";
      time.textContent = item.time || "";
      row.appendChild(time);

      const status = document.createElement("span");
      status.className = "result-status " + (item.threat ? "status-threat" : "status-clean");
      status.textContent = item.threat ? "Amenaza" : "Seguro";
      row.appendChild(status);

      list.appendChild(row);
    }
  }

  // ─── Clear ──────────────────────────────────────────────────────────────────
  clearBtn.addEventListener("click", () => {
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
