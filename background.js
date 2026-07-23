/* ============================================================
   Digital Softs - Email URL Security Scanner
   Background Service Worker
   ============================================================ */

const STORAGE_KEYS = {
  API_BASE: "ds_api_base",
  API_KEY: "ds_api_key",
  AUTO_SCAN: "ds_auto_scan",
  NOTIFICATIONS: "ds_notifications",
};

async function readJson(response) {
  const text = await response.text();
  if (!text) return {};
  try {
    return JSON.parse(text);
  } catch {
    return {};
  }
}

async function checkUrlsForThreats(urls) {
  const config = {
    apiBase: (await chrome.storage.local.get(STORAGE_KEYS.API_BASE))[STORAGE_KEYS.API_BASE] || "http://127.0.0.1:8000",
    apiKey: (await chrome.storage.local.get(STORAGE_KEYS.API_KEY))[STORAGE_KEYS.API_KEY] || "",
    notifications: (await chrome.storage.local.get(STORAGE_KEYS.NOTIFICATIONS))[STORAGE_KEYS.NOTIFICATIONS] !== "false",
  };

  const showNotifs = config.notifications;
  const threats = [];

  for (const url of urls) {
    try {
      const headers = { "Content-Type": "application/json" };
      if (config.apiKey) headers["X-API-Key"] = config.apiKey;

      const resp = await fetch(config.apiBase + "/predict", {
        method: "POST",
        headers: headers,
        body: JSON.stringify({
          url: url,
          model_name: "RandomForest",
          use_ai_agent: true,
          use_threat_intel: true,
        }),
      });

      if (!resp.ok) continue;

      const data = await readJson(resp);
      if (data.prediction === "malicious" || data.prediction === "suspicious") {
        threats.push({ url: url, prediction: data.prediction, confidence: data.confidence });
      }
    } catch {
      // Skip errors silently
    }
  }

  if (threats.length > 0 && showNotifs) {
    const maliciousCount = threats.filter(t => t.prediction === "malicious").length;
    const suspiciousCount = threats.filter(t => t.prediction === "suspicious").length;

    chrome.notifications.create({
      type: "basic",
      iconUrl: "icons/icon128.png",
      title: "Digital Softs - Threat Alert",
      message: `Found ${maliciousCount} malicious and ${suspiciousCount} suspicious URLs`,
      priority: 2,
    });
  }

  return threats;
}

chrome.runtime.onMessage.addListener(function(request, sender, sendResponse) {
  if (request.action === "scanUrls") {
    checkUrlsForThreats(request.urls).then(function(threats) {
      sendResponse({ threats: threats });
    });
    return true;
  }
});

chrome.runtime.onInstalled.addListener(function() {
  chrome.contextMenus.create({
    id: "scan-url",
    title: "Scan URL with Digital Softs",
    contexts: ["link"],
  });
});

chrome.contextMenus.onClicked.addListener(function(info, tab) {
  if (info.menuItemId === "scan-url" && info.linkUrl) {
    chrome.storage.local.set({ ds_context_url: info.linkUrl });
    chrome.action.openPopup();
  }
});

console.log("Digital Softs background service worker loaded.");
