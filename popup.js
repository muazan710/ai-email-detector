/* ============================================================
   CONFIGURATION
   ============================================================ */
const STORAGE_KEYS = {
  API_BASE: "ds_api_base",
  API_KEY: "ds_api_key",
  AUTO_SCAN: "ds_auto_scan",
  NOTIFICATIONS: "ds_notifications",
};

function getDefaults() {
  return {
    apiBase: localStorage.getItem(STORAGE_KEYS.API_BASE) || "http://127.0.0.1:8000",
    apiKey: localStorage.getItem(STORAGE_KEYS.API_KEY) || "",
    autoScan: localStorage.getItem(STORAGE_KEYS.AUTO_SCAN) === "true",
    notifications: localStorage.getItem(STORAGE_KEYS.NOTIFICATIONS) !== "false",
  };
}

let config = getDefaults();

/* ============================================================
   DOM REFS
   ============================================================ */
const $ = (id) => document.getElementById(id);

const urlInput = $("urlInput");
const clearBtn = $("clearBtn");
const scanBtn = $("scanBtn");
const scanEmailBtn = $("scanEmailBtn");
const newScanBtn = $("newScanBtn");
const statusDot = $("statusDot");
const statusText = $("statusText");
const settingsBtn = $("settingsBtn");
const settingsPanel = $("settingsPanel");
const settingsClose = $("settingsClose");
const settingsSave = $("settingsSave");
const settingsApiBase = $("settingsApiBase");
const settingsApiKey = $("settingsApiKey");
const autoScanToggle = $("autoScanToggle");
const notifToggle = $("notifToggle");
const toast = $("toast");
const aiToggle = $("aiToggle");
const intelToggle = $("intelToggle");

/* ============================================================
   VIEWS
   ============================================================ */
const views = {
  default: $("defaultView"),
  loading: $("loadingView"),
  result: $("resultView"),
  emailResults: $("emailResultsView"),
  empty: $("emptyView"),
  error: $("errorView"),
};

function showView(viewName) {
  Object.keys(views).forEach((key) => {
    views[key].style.display = key === viewName ? "" : "none";
  });
}

/* ============================================================
   API
   ============================================================ */
async function readJson(response) {
  const text = await response.text();
  if (!text) return {};
  try {
    return JSON.parse(text);
  } catch {
    throw new Error("Invalid response from " + response.url + ". Check backend.");
  }
}

/* ============================================================
   HEALTH CHECK
   ============================================================ */
async function checkHealth() {
  try {
    const resp = await fetch(config.apiBase + "/health", { signal: AbortSignal.timeout(3000) });
    if (resp.ok) {
      statusDot.className = "status-dot connected";
      statusText.textContent = "Connected";
      return true;
    }
    throw new Error("Not OK");
  } catch {
    statusDot.className = "status-dot disconnected";
    statusText.textContent = "Disconnected";
    return false;
  }
}

/* ============================================================
   SCAN URL
   ============================================================ */
async function scanUrl(url) {
  const useAI = aiToggle.classList.contains("active");
  const useIntel = intelToggle.classList.contains("active");

  showView("loading");
  $("loadingUrl").textContent = url;

  try {
    const headers = { "Content-Type": "application/json" };
    if (config.apiKey) headers["X-API-Key"] = config.apiKey;

    const resp = await fetch(config.apiBase + "/predict", {
      method: "POST",
      headers: headers,
      body: JSON.stringify({
        url: url,
        model_name: "RandomForest",
        use_ai_agent: useAI,
        use_threat_intel: useIntel,
      }),
    });

    const data = await readJson(resp);

    if (!resp.ok) {
      throw new Error(data.detail || "Scan failed");
    }

    renderResult(data, url);
    showView("result");
  } catch (err) {
    $("errorText").textContent = err.message;
    showView("error");
  }
}

/* ============================================================
   RENDER RESULTS
   ============================================================ */
function renderResult(data, url) {
  const prediction = data.prediction || "unknown";
  const confidence = data.confidence || 0;

  const badge = $("resultBadge");
  badge.className = "result-badge " + prediction;
  const icons = { safe: "G", suspicious: "Y", malicious: "R" };
  badge.textContent = (icons[prediction] || "?") + " " + prediction.toUpperCase();

  $("resultUrlDisplay").textContent = url;
  $("resultConfidence").textContent = (confidence * 100).toFixed(1) + "%";
  $("confBar").style.width = (confidence * 100) + "%";
  const confColors = { safe: "var(--safe)", suspicious: "var(--suspicious)", malicious: "var(--malicious)" };
  $("confBar").style.background = confColors[prediction] || "var(--accent)";

  const aiBox = $("resultAiBox");
  if (data.ai_agent) {
    aiBox.style.display = "block";
    $("aiExplanation").textContent = data.ai_agent.explanation || "No explanation";
    $("aiRiskSummary").textContent = data.ai_agent.risk_summary || "";
  } else {
    aiBox.style.display = "none";
  }

  const intelBox = $("resultIntelBox");
  if (data.threat_intel) {
    intelBox.style.display = "block";
    const intel = data.threat_intel;
    $("intelComparison").textContent = intel.threat_comparison || intel.comparison || "No comparison";
    const vt = data.virustotal || {};
    var lines = [];
    lines.push("VirusTotal: " + (vt.reputation ?? "N/A"));
    lines.push("Detection: " + (vt.detection_count ?? 0) + "/" + (vt.total_results ?? 0));
    lines.push("AbuseIPDB: " + (intel.abuseipdb?.listed ? "Listed" : "Clear"));
    lines.push("OpenPhish: " + (intel.openphish?.listed ? "Listed" : "Clear"));
    lines.push("URLHaus: " + (intel.urlhaus?.listed ? "Listed" : "Clear"));
    $("intelDetails").textContent = lines.join(" | ");
  } else {
    intelBox.style.display = "none";
  }

  const container = $("modelResults");
  container.innerHTML = "";
  if (data.model_results) {
    Object.entries(data.model_results).forEach(function(entry) {
      var name = entry[0];
      var m = entry[1];
      var pct = Math.round((m.confidence || 0) * 100);
      var col = m.prediction === "safe" ? "var(--safe)" : m.prediction === "suspicious" ? "var(--suspicious)" : "var(--malicious)";
      var card = document.createElement("div");
      card.className = "model-mini";
      card.innerHTML = "<div class=model-mini-name>" + name + "</div><div class=model-mini-badge style=color:" + col + ">" + m.prediction.toUpperCase() + "</div><div class=model-mini-bar-bg><div class=model-mini-bar style=width:" + pct + "%;background:" + col + "></div><div class=model-mini-conf>" + pct + "%</div>";
      container.appendChild(card);
    });
  }
}

/* ============================================================
   SCAN EMAIL URLs
   ============================================================ */
async function scanEmailUrls() {
  showView("loading");
  $("loadingUrl").textContent = "Scanning email for URLs...";

  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const results = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: extractUrlsFromPage,
    });
    const urls = results[0]?.result || [];

    if (urls.length === 0) {
      showView("empty");
      return;
    }

    const scanResults = [];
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
            use_ai_agent: aiToggle.classList.contains("active"),
            use_threat_intel: intelToggle.classList.contains("active"),
          }),
        });

        const data = await readJson(resp);
        if (resp.ok) {
          scanResults.push({ url: url, prediction: data.prediction, confidence: data.confidence });
        } else {
          scanResults.push({ url: url, prediction: "error", confidence: 0, error: data.detail });
        }
      } catch {
        scanResults.push({ url: url, prediction: "error", confidence: 0, error: "Network error" });
      }
    }

    renderEmailResults(scanResults);
    showView("emailResults");
  } catch (err) {
    $("errorText").textContent = "Cannot scan email: " + err.message;
    showView("error");
  }
}

/* ============================================================
   EXTRACT URLs FROM PAGE
   ============================================================ */
function extractUrlsFromPage() {
  var urlRegex = /https?:\/\/[^\s<>"']+|www\.[^\s<>"']+/gi;
  var textNodes = [];
  var urls = new Set();

  function walk(node) {
    if (node.nodeType === 3) {
      textNodes.push(node.textContent);
    } else if (node.nodeType === 1 && ["SCRIPT", "STYLE", "NOSCRIPT"].indexOf(node.tagName) === -1) {
      node.childNodes.forEach(walk);
    }
  }
  walk(document.body);

  textNodes.forEach(function(text) {
    var matches = text.match(urlRegex);
    if (matches) {
      matches.forEach(function(m) {
        var url = m.indexOf("www.") === 0 ? "https://" + m : m;
        url = url.replace(/[.,;:!?)]+$/, "");
        if (url.length > 5) urls.add(url);
      });
    }
  });

  document.querySelectorAll("a[href]").forEach(function(a) {
    var href = a.href;
    if (href.indexOf("http://") === 0 || href.indexOf("https://") === 0) {
      urls.add(href);
    }
  });

  return Array.from(urls).slice(0, 20);
}

/* ============================================================
   RENDER EMAIL RESULTS
   ============================================================ */
function renderEmailResults(results) {
  const container = $("emailResultsList");
  container.innerHTML = "";

  if (results.length === 0) {
    container.innerHTML = "<div class=text-muted style=text-align:center;padding:20px;>No URLs found in this email.</div>";
    return;
  }

  var safe = 0, suspicious = 0, malicious = 0, errors = 0;
  results.forEach(function(r) {
    if (r.prediction === "safe") safe++;
    else if (r.prediction === "suspicious") suspicious++;
    else if (r.prediction === "malicious") malicious++;
    else errors++;
  });

  $("emailStats").innerHTML = "<div class=stat-chip>" + safe + " Safe</div><div class=stat-chip>" + suspicious + " Suspicious</div><div class=stat-chip>" + malicious + " Malicious</div>" + (errors ? "<div class=stat-chip>" + errors + " Errors</div>" : "");

  results.forEach(function(item) {
    var div = document.createElement("div");
    div.className = "email-url-item " + item.prediction;
    var predText = item.error ? "Error: " + item.error : item.prediction.toUpperCase() + " | " + (item.confidence * 100).toFixed(1) + "%";
    div.innerHTML = "<div class=email-url-content><div class=email-url-text title=" + item.url + ">" + item.url + "</div><div class=email-url-pred>" + predText + "</div>";
    container.appendChild(div);
  });
}

/* ============================================================
   TOAST NOTIFICATION
   ============================================================ */
var toastTimer = null;

function showToast(message, type) {
  if (!type) type = "success";
  toast.className = "toast " + type;
  toast.textContent = message;
  toast.style.display = "block";
  clearTimeout(toastTimer);
  toastTimer = setTimeout(function() {
    toast.style.display = "none";
  }, 3000);
}

/* ============================================================
   SETTINGS
   ============================================================ */
function loadSettings() {
  settingsApiBase.value = config.apiBase;
  settingsApiKey.value = config.apiKey;
  autoScanToggle.classList.toggle("active", config.autoScan);
  notifToggle.classList.toggle("active", config.notifications);
}

function saveSettings() {
  config.apiBase = settingsApiBase.value.trim() || "http://127.0.0.1:8000";
  config.apiKey = settingsApiKey.value.trim();
  config.autoScan = autoScanToggle.classList.contains("active");
  config.notifications = notifToggle.classList.contains("active");

  Object.entries(STORAGE_KEYS).forEach(function(entry) {
    var key = entry[0];
    var storageKey = entry[1];
    var k = key.charAt(0).toLowerCase() + key.slice(1);
    var val = config[k];
    if (val !== undefined) {
      localStorage.setItem(storageKey, String(val));
    }
  });

  settingsPanel.classList.remove("open");
  checkHealth();
  showToast("Settings saved", "success");
}

/* ============================================================
   TOGGLE BUTTONS
   ============================================================ */
function toggleButton(el) {
  el.classList.toggle("active");
}

/* ============================================================
   EVENT LISTENERS
   ============================================================ */
scanBtn.addEventListener("click", function() {
  var url = urlInput.value.trim();
  if (!url) {
    showToast("Please enter a URL", "error");
    return;
  }
  scanUrl(url);
});

scanEmailBtn.addEventListener("click", scanEmailUrls);

newScanBtn.addEventListener("click", function() {
  showView("default");
  urlInput.value = "";
  urlInput.focus();
});

clearBtn.addEventListener("click", function() {
  urlInput.value = "";
  urlInput.focus();
});

urlInput.addEventListener("keydown", function(e) {
  if (e.key === "Enter") scanBtn.click();
});

settingsBtn.addEventListener("click", function() {
  loadSettings();
  settingsPanel.classList.add("open");
});

settingsClose.addEventListener("click", function() {
  settingsPanel.classList.remove("open");
});

settingsSave.addEventListener("click", saveSettings);

document.querySelectorAll(".toggle-switch-track").forEach(function(track) {
  track.addEventListener("click", function() {
    toggleButton(this);
  });
});

aiToggle.addEventListener("click", function() { toggleButton(aiToggle); });
intelToggle.addEventListener("click", function() { toggleButton(intelToggle); });

document.addEventListener("keydown", function(e) {
  if (e.key === "Escape" && settingsPanel.classList.contains("open")) {
    settingsPanel.classList.remove("open");
  }
});

/* ============================================================
   ESCAPE HTML
   ============================================================ */
function escapeHtml(value) {
  var s = String(value ?? "");
  s = s.split("&").join("&" + "amp;");
  s = s.split("<").join("&" + "lt;");
  s = s.split(">").join("&" + "gt;");
  s = s.split('"').join("&" + "quot;");
  s = s.split("'").join("&#" + "039;");
  return s;
}

/* ============================================================
   INIT
   ============================================================ */
document.addEventListener("DOMContentLoaded", function() {
  loadSettings();
  checkHealth();

  if (navigator.clipboard) {
    navigator.clipboard.readText().then(function(text) {
      var trimmed = text.trim();
      if (trimmed && (trimmed.indexOf("http://") === 0 || trimmed.indexOf("https://") === 0 || trimmed.indexOf("www.") === 0)) {
        urlInput.value = trimmed;
      }
    }).catch(function() {});
  }

  setInterval(checkHealth, 30000);
});
