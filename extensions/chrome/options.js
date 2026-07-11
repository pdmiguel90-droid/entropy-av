// SPDX-License-Identifier: GPL-3.0-or-later

// Entropy-AV Options Page Logic

const api = typeof browser !== "undefined" && browser.runtime ? browser : chrome;

const DEFAULTS = {
  scanOnComplete: true,
  checkSuspiciousUrls: true,
  antiPhishing: true,
  searchRating: true
};

async function loadSettings() {
  try {
    const result = await api.storage.sync.get(Object.keys(DEFAULTS));
    for (const [key, defaultValue] of Object.entries(DEFAULTS)) {
      const el = document.getElementById(key);
      if (el) el.checked = result[key] !== undefined ? result[key] : defaultValue;
    }
  } catch (e) {
    for (const [key, defaultValue] of Object.entries(DEFAULTS)) {
      const el = document.getElementById(key);
      if (el) el.checked = defaultValue;
    }
  }
}

async function saveSetting(key, value) {
  try {
    await api.storage.sync.set({ [key]: value });
  } catch (e) {}
}

function setupListeners() {
  for (const key of Object.keys(DEFAULTS)) {
    const el = document.getElementById(key);
    if (el && !el.disabled) {
      el.addEventListener("change", () => saveSetting(key, el.checked));
    }
  }
}

document.addEventListener("DOMContentLoaded", () => {
  loadSettings();
  setupListeners();
});
