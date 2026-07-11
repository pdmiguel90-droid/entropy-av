// SPDX-License-Identifier: GPL-3.0-or-later

// Entropy-AV Thunderbird Extension - background.js

const NATIVE_HOST = "com.entropyav.scanner";
const MAX_RESULTS = 100;

let port = null;
let results = [];
let paused = false;
let settings = { scanOnComplete: true, checkSuspiciousUrls: true };

// ─── Helpers ──────────────────────────────────────────────────────────────────
function now() {
  const d = new Date();
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function updateBadge() {
  const threats = results.filter(r => r.threat).length;
  if (threats > 0) {
    browser.browserAction.setBadgeText({ text: String(threats) });
    browser.browserAction.setBadgeBackgroundColor({ color: "#ef4444" });
    browser.browserAction.setIcon({ path: "icons/shield_warn.svg" });
  } else {
    browser.browserAction.setBadgeText({ text: paused ? "⏸" : "" });
    browser.browserAction.setBadgeBackgroundColor({ color: "#22c55e" });
    browser.browserAction.setIcon({ path: "icons/entropy-av.svg" });
  }
}

function addResult(filePath, threat, threatName, url) {
  results.push({
    filePath: filePath || "",
    url: url || "",
    threat: !!threat,
    threatName: threatName || "",
    time: now()
  });
  if (results.length > MAX_RESULTS) results.shift();
  try {
    browser.storage.local.set({ "entropy-av_results": results.slice(-50) });
  } catch (e) {}
  updateBadge();
}

// ─── Load settings ────────────────────────────────────────────────────────────
async function loadSettings() {
  try {
    const result = await browser.storage.sync.get(Object.keys(settings));
    settings = { ...settings, ...result };
  } catch (e) {
    console.error("Entropy-AV TB: Error loading settings:", e);
  }
  try {
    const saved = await browser.storage.local.get("entropy-av_results");
    if (saved["entropy-av_results"]) results = saved["entropy-av_results"];
  } catch (e) {}
  updateBadge();
}

// ─── Native host connection ───────────────────────────────────────────────────
function connectNativeHost() {
  try {
    port = browser.runtime.connectNative(NATIVE_HOST);
    port.onMessage.addListener(handleNativeResponse);
    port.onDisconnect.addListener(() => {
      port = null;
      setTimeout(connectNativeHost, 5000);
    });
  } catch (e) {
    console.error("Entropy-AV TB: Native host error:", e);
  }
}

function handleNativeResponse(response) {
  if (response.command === "phishing_result") {
    if (response.threatDetected) {
      var reasons = (response.reasons || []).join("; ");
      addResult("Correo: " + (response.subject || ""), true,
                response.threatName + (reasons ? " (" + reasons + ")" : ""));
      if (response.suspiciousAttachments && response.suspiciousAttachments.length > 0) {
        response.suspiciousAttachments.forEach(function(filename) {
          addResult("Adjunto: " + filename, true, "Extensión peligrosa");
        });
      }
    }
    updateBadge();
    return;
  }
  if (response.threatDetected) {
    addResult(response.filePath || response.url, true,
              response.threatName, response.url);
    if (response.downloadId) {
      browser.downloads.cancel(response.downloadId);
      browser.downloads.erase({ id: response.downloadId });
    }
  } else {
    addResult(response.filePath || response.url, false, "", response.url);
  }
}

function sendToHost(msg) {
  if (!port) return;
  port.postMessage(msg);
}

// ─── Popup messages & link checks ─────────────────────────────────────────────
browser.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.command === "get_results") {
    sendResponse({ results: results.slice(-50), paused });
    return Promise.resolve();
  }
  if (msg.command === "clear_results") {
    results = [];
    try { browser.storage.local.remove("entropy-av_results"); } catch (e) {}
    updateBadge();
    sendResponse({ cleared: true });
    return Promise.resolve();
  }
  if (msg.command === "toggle_pause") {
    paused = !paused;
    updateBadge();
    sendResponse({ paused });
    return Promise.resolve();
  }
  if (msg.command === "check_link") {
    if (settings.checkSuspiciousUrls && !paused)
      sendToHost({ command: "check_url", url: msg.url });
    return Promise.resolve();
  }
});

// ─── Download scanner ─────────────────────────────────────────────────────────
browser.downloads.onChanged.addListener((delta) => {
  if (!settings.scanOnComplete || paused) return;
  if (delta.state && delta.state.current === "complete") {
    browser.downloads.search({ id: delta.id }).then((downloads) => {
      if (downloads && downloads.length > 0) {
        sendToHost({ command: "scan", filePath: downloads[0].filename, downloadId: delta.id });
      }
    });
  }
});

// ─── Email analysis via C++ ─────────────────────────────────────────────────
// All phishing & attachment rules are centralized in the C++ native host.
// The extension serves as a lightweight bridge.

if (browser.messageDisplay) {
  browser.messageDisplay.onMessageDisplayed.addListener(async (tab, message) => {
    if (paused) return;
    try {
      const full = await browser.messages.getFull(message.id);
      let bodyText = "";
      let attachments = [];

      function extractParts(part) {
        if (part.body) bodyText += part.body;
        if (part.headers && part.headers["content-disposition"]) {
          const disp = part.headers["content-disposition"].join(" ");
          const match = disp.match(/filename[^;=\n]*=([^;\n]*)/i);
          if (match) {
            const filename = match[1].replace(/['"]/g, "").trim();
            attachments.push(filename);
          }
        }
        if (part.parts) part.parts.forEach(extractParts);
      }
      extractParts(full);

      // Forward everything to C++ for analysis
      sendToHost({
        command: "check_email",
        subject: message.subject,
        from: message.author,
        body: bodyText.substring(0, 5000),
        attachments: attachments
      });
    } catch (e) {
      console.error("Entropy-AV TB: Error analyzing message:", e);
    }
  });
}

// ─── Settings change listener ─────────────────────────────────────────────────
browser.storage.onChanged.addListener((changes) => {
  for (const key of Object.keys(changes)) {
    if (key in settings) settings[key] = changes[key].newValue;
  }
});

// ─── Init ─────────────────────────────────────────────────────────────────────
loadSettings().then(connectNativeHost);
