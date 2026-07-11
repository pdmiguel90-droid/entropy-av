// SPDX-License-Identifier: GPL-3.0-or-later

// Entropy-AV Firefox Extension - background.js

const NATIVE_HOST = "com.entropyav.scanner";
const MAX_RESULTS = 100;

let port = null;
let results = [];
let paused = false;
let settings = { scanOnComplete: true, checkSuspiciousUrls: true, antiPhishing: true, searchRating: true };
let urlCache = new Map(); // url -> { threat, threatName }

// ─── Detail helpers ────────────────────────────────────────────────────────────
function inferEventType(item) {
  if (item.filePath && item.url) return "download";
  if (item.threatName && item.threatName.indexOf("Phishing: ") === 0) return "phishing";
  if (item.url) return "url_check";
  if (item.filePath) return "scan";
  return "unknown";
}

function inferSource(threatName) {
  if (!threatName) return "";
  if (threatName.indexOf("Phishing: ") === 0) return "Phishing";
  if (threatName.indexOf("Heuristic.") === 0) return "Heuristics";
  if (threatName.indexOf("Cloud.") === 0) return "Cloud";
  if (threatName.indexOf("Win.") === 0 || threatName.indexOf("Unix.") === 0 ||
      threatName.indexOf("Mac.") === 0 || threatName.indexOf("Android.") === 0)
    return "Database";
  return "";
}

function extractScore(threatName) {
  if (!threatName) return 0;
  var m = threatName.match(/Score:\s*(\d+)/i);
  return m ? parseInt(m[1], 10) : 0;
}

// ─── Helpers ──────────────────────────────────────────────────────────────────
function now() {
  const d = new Date();
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function fullTime() {
  return new Date().toISOString();
}

function updateBadge() {
  const threats = results.filter(r => r.threat).length;
  if (threats > 0) {
    browser.browserAction.setBadgeText({ text: String(threats) });
    browser.browserAction.setBadgeBackgroundColor({ color: "#ef4444" });
    browser.browserAction.setIcon({ path: "icons/shield_warn.svg" });
  } else {
    browser.browserAction.setBadgeText({ text: paused ? "\u23F8" : "" });
    browser.browserAction.setBadgeBackgroundColor({ color: "#22c55e" });
    browser.browserAction.setIcon({ path: "icons/entropy-av.svg" });
  }
}

function addResult(filePath, threat, threatName, url, extra) {
  extra = extra || {};
  var item = {
    filePath: filePath || "",
    url: url || "",
    threat: !!threat,
    threatName: threatName || "",
    time: now(),
    fullTime: fullTime(),
    eventType: extra.eventType || inferEventType({ filePath: filePath, url: url, threatName: threatName }),
    detectionSource: extra.source || inferSource(threatName),
    riskScore: extra.riskScore || extractScore(threatName),
    reasons: extra.reasons || [],
    hash: extra.hash || "",
    fileSize: extra.fileSize || 0,
    pid: extra.pid || 0,
    sources: extra.sources || []
  };
  results.push(item);
  if (results.length > MAX_RESULTS) results.shift();
  persistState();
  updateBadge();
}

// ─── Persistent state ─────────────────────────────────────────────────────────
async function persistState() {
  try {
    await browser.storage.local.set({
      "entropy-av_state": {
        results: results.slice(-50).map(function (r) {
          return {
            filePath: r.filePath, url: r.url, threat: r.threat,
            threatName: r.threatName, time: r.time,
            eventType: r.eventType, detectionSource: r.detectionSource,
            riskScore: r.riskScore, hash: r.hash, fileSize: r.fileSize,
            pid: r.pid, reasons: r.reasons, sources: r.sources
          };
        }),
        paused: paused,
        settings: settings
      }
    });
  } catch (e) {
    console.warn("Entropy-AV: persistState:", e);
  }
}

// ─── Load settings ────────────────────────────────────────────────────────────
async function loadSettings() {
  try {
    const result = await browser.storage.sync.get(Object.keys(settings));
    settings = { ...settings, ...result };
  } catch (e) {
    console.error("Entropy-AV: Error loading settings:", e);
  }
  try {
    const saved = await browser.storage.local.get("entropy-av_state");
    const state = saved["entropy-av_state"];
    if (state) {
      results = (state.results || []).map(function (r) {
        r.fullTime = "";
        return r;
      });
      paused = state.paused || false;
      if (state.settings) settings = { ...settings, ...state.settings };
    }
  } catch (e) {}
  // Also load legacy results from local
  try {
    const legacy = await browser.storage.local.get("entropy-av_results");
    if (legacy["entropy-av_results"] && results.length === 0)
      results = legacy["entropy-av_results"];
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
    console.error("Entropy-AV: Native host error:", e);
  }
}

function handleNativeResponse(response) {
  // Cache URL results for content script
  if (response.url && response.command === "url_result") {
    urlCache.set(response.url, {
      threat: response.threatDetected,
      threatName: response.threatName || ""
    });
    if (urlCache.size > 500) {
      const keys = urlCache.keys();
      for (let i = 0; i < 100; i++) urlCache.delete(keys.next().value);
    }
  }
  if (response.threatDetected) {
    addResult(response.filePath || response.url, true,
              response.threatName, response.url, {
                source: response.source || "",
                hash: response.hash || "",
                fileSize: response.fileSize || 0,
                reasons: response.reasons || []
              });
    if (response.downloadId) {
      browser.downloads.cancel(response.downloadId);
      browser.downloads.erase({ id: response.downloadId });
    }
  } else {
    addResult(response.filePath || response.url, false, "", response.url, {
      source: response.source || "",
      hash: response.hash || "",
      fileSize: response.fileSize || 0
    });
  }
}

function sendToHost(msg) {
  if (!port) return;
  port.postMessage(msg);
}

// ─── Popup messages ───────────────────────────────────────────────────────────
browser.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.command === "get_results") {
    sendResponse({ results: results.slice(-50), paused });
    return Promise.resolve();
  }
  if (msg.command === "get_result_detail") {
    var idx = msg.index;
    if (idx >= 0 && idx < results.length) {
      sendResponse({ result: results[results.length - 1 - idx] });
    } else {
      sendResponse({ result: null });
    }
    return Promise.resolve();
  }
  if (msg.command === "clear_results") {
    results = [];
    try { browser.storage.local.remove("entropy-av_results"); } catch (e) {}
    try { browser.storage.local.remove("entropy-av_state"); } catch (e) {}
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
  if (msg.command === "batch_check_urls") {
    const urls = msg.urls || [];
    const results_batch = urls.map(function (u) {
      const cached = urlCache.get(u);
      return {
        url: u,
        threat: cached ? cached.threat : false,
        threatName: cached ? cached.threatName : "",
        checked: !!cached
      };
    });
    const uncached = urls.filter(function (u) { return !urlCache.has(u); });
    uncached.forEach(function (u) {
      sendToHost({ command: "check_url", url: u });
    });
    sendResponse({ results: results_batch });
    return Promise.resolve();
  }
  if (msg.command === "phishing_form_detected") {
    addResult("", true, "Phishing: " + (msg.formDomain || ""), msg.pageUrl,
              { eventType: "phishing", source: "Phishing" });
    sendResponse({ logged: true });
    return Promise.resolve();
  }
  if (msg.command === "get_settings") {
    sendResponse({ settings: settings });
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

// ─── Suspicious URL scanner via webRequest ────────────────────────────────────
const SUSPICIOUS_PATTERNS = [
  /\.exe$/i, /\.msi$/i, /\.bat$/i, /\.cmd$/i, /\.ps1$/i,
  /\.vbs$/i, /\.jar$/i, /\.scr$/i, /\.pif$/i, /\.com$/i,
  /phish/i, /malware/i, /exploit/i, /hack/i
];

browser.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (!settings.checkSuspiciousUrls || paused) return;
    if (SUSPICIOUS_PATTERNS.some(p => p.test(details.url))) {
      sendToHost({ command: "check_url", url: details.url });
    }
  },
  { urls: ["<all_urls>"] }
);

// ─── Settings change listener ─────────────────────────────────────────────────
browser.storage.onChanged.addListener((changes) => {
  for (const key of Object.keys(changes)) {
    if (key in settings) settings[key] = changes[key].newValue;
  }
});

// ─── Init ─────────────────────────────────────────────────────────────────────
loadSettings().then(connectNativeHost);
