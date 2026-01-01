/* PhishGuard — Background Service Worker (MV3)
   Core: auto-scan tabs, gather content features, call API, show warning/notify, handle explain + block/unblock. */

const LOG = false; // set true while debugging
const DEFAULTS = {
  apiUrl: "http://localhost:8000",
  apiKey: "123",                 // override in Options if your API enables auth
  autoScan: true,
  topN: 3,
  safeList: [],                  // user-managed safe domains (root domains)
  analysisMode: "both",          // "url" | "content" | "both"
  blockList: []                  // NEW: user-managed blocked domains (root domains)
};

const API_TIMEOUT_MS   = 5000;   // API hard timeout
const API_MAX_RETRIES  = 2;      // retries after first attempt
const SCAN_COOLDOWN_MS = 8000;   // per (tabId,url)
const NOTIFY_ICON      = "icons/icon128.png";

/* -------- logger -------- */
function dbg(...args) { if (LOG) console.log("BG:", ...args); }

/* -------- settings -------- */
async function getCfg() {
  return new Promise((resolve) => chrome.storage.sync.get(DEFAULTS, resolve));
}

/* -------- URL guards -------- */
function isHttp(url = "") { return /^https?:/i.test(url); }
function isInjectable(url = "") {
  if (!url) return false;
  const blocked = [
    /^chrome:\/\//i, /^edge:\/\//i, /^about:/i,
    /^chrome-extension:\/\//i,
    /^https?:\/\/chrome\.google\.com\/webstore/i
  ];
  return blocked.every(re => !re.test(url)) && isHttp(url);
}

/* -------- root-domain helpers (Safe/Block Lists) -------- */
/** Extract a reasonable root domain. Covers common 2nd-level TLDs like co.uk, com.au. */
function rootDomain(u = "") {
  try {
    const host = new URL(u).hostname.toLowerCase();
    const parts = host.split(".");
    if (parts.length <= 2) return host;
    // common second-level list (extend if needed)
    const sld = new Set(["co","com","org","net","gov","edu"]);
    return sld.has(parts[parts.length - 2]) && parts.length >= 3
      ? parts.slice(-3).join(".")
      : parts.slice(-2).join(".");
  } catch {
    return "";
  }
}
function isWhitelisted(url, list = []) {
  const rd = rootDomain(url);
  return !!rd && Array.isArray(list) && list.includes(rd);
}
function isBlocked(url, list = []) {
  const rd = rootDomain(url);
  return !!rd && Array.isArray(list) && list.includes(rd);
}

/* -------- ensure content.js on real pages -------- */
async function ensureContentScript(tabId) {
  try {
    await chrome.scripting.executeScript({ target: { tabId }, files: ["content.js"] });
  } catch (_) { /* ignored on restricted pages */ }
}

/* -------- safe tab messaging -------- */
function sendMessageSafe(tabId, payload) {
  return new Promise((resolve) => {
    chrome.tabs.sendMessage(tabId, payload, (res) => {
      const err = chrome.runtime.lastError; // consume lastError to suppress warnings
      if (err) return resolve(null);
      resolve(res || null);
    });
  });
}

/* -------- fetch JSON with timeout + retries (expo backoff) -------- */
async function fetchJsonWithRetry(url, options, timeoutMs, maxRetries) {
  const attempt = async () => {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetch(url, { ...options, signal: ctrl.signal });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return await res.json();
    } finally {
      clearTimeout(timer);
    }
  };

  for (let i = 0; i <= maxRetries; i++) {
    try {
      return await attempt();
    } catch (e) {
      if (i === maxRetries) throw e;
      const backoff = 250 * Math.pow(2, i); // 250ms, 500ms, ...
      await new Promise(r => setTimeout(r, backoff));
    }
  }
}

/* -------- API wrapper -------- */
async function callApi(path, body) {
  const cfg = await getCfg();
  const headers = { "Content-Type": "application/json" };
  if (cfg.apiKey) headers["x-api-key"] = cfg.apiKey;
  const url = `${cfg.apiUrl}${path}`;
  return fetchJsonWithRetry(
    url,
    { method: "POST", headers, body: JSON.stringify(body || {}) },
    API_TIMEOUT_MS,
    API_MAX_RETRIES
  );
}

/* -------- get content features via content.js -------- */
async function getContentFeatures(tabId) {
  try {
    const tab = await chrome.tabs.get(tabId).catch(() => null);
    if (!tab || !isInjectable(tab.url)) return {};

    await ensureContentScript(tabId);

    return await new Promise((resolve) => {
      chrome.tabs.sendMessage(tabId, { type: "GET_CONTENT_FEATURES" }, (res) => {
        const err = chrome.runtime.lastError; // suppress warning if no receiver
        if (err) return resolve({});
        if (!res || !res.ok) return resolve({});
        resolve(res.features || {});
      });
    });
  } catch {
    return {};
  }
}

/* -------- install defaults -------- */
chrome.runtime.onInstalled.addListener(async () => {
  await chrome.storage.sync.set(await getCfg());
  dbg("installed; defaults ensured");
});

/* -------- per-tab+url rate limit -------- */
const lastScan = new Map(); // key: `${tabId}::${url}` → timestamp
function shouldScan(tabId, url) {
  const key = `${tabId}::${url}`;
  const now = Date.now();
  const prev = lastScan.get(key) || 0;
  if (now - prev < SCAN_COOLDOWN_MS) return false;
  lastScan.set(key, now);
  return true;
}

/* -------- main: auto-scan on tab load complete -------- */
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  const cfg = await getCfg();
  if (!cfg.autoScan) return;
  if (changeInfo.status !== "complete") return;
  if (!tab || !isInjectable(tab.url)) return;

  // NEW: Block List takes precedence — show block overlay and skip scanning
  if (isBlocked(tab.url, cfg.blockList || [])) {
    await ensureContentScript(tabId);
    await sendMessageSafe(tabId, { type: "SHOW_BLOCK" });
    dbg("blocked (blockList)", tab.url);
    return;
  }

  // Skip scans on Safe List and ensure any warning bar is hidden
  if (isWhitelisted(tab.url, cfg.safeList || [])) {
    await sendMessageSafe(tabId, { type: "HIDE_WARNING" });
    dbg("skip (safeList)", tab.url);
    return;
  }

  if (!shouldScan(tabId, tab.url)) { dbg("skip (cooldown)", tabId, tab.url); return; }

  dbg("scanning", tabId, tab.url);
  try {
    // 1) collect page content features
    const contentFeatures = await getContentFeatures(tabId);

    // 2) call API with URL + content features + top_n + analysis_mode
    const raw = await callApi("/score", {
      url: tab.url,
      content_features: contentFeatures,
      top_n: cfg.topN,
      analysis_mode: cfg.analysisMode
    });
    dbg("score (raw)", raw);

    // 3) normalize → prefer blended/adjusted final values
    const scoreFinal = Number(raw.score_final ?? raw.score ?? 0);
    const labelFinal = Number(raw.label_final ?? raw.label ?? 0);
    const data = { ...raw, score: scoreFinal, label: labelFinal };

    // 4) act on final label
    if (data.label === 1) {
      try {
        chrome.notifications.create({
          type: "basic",
          iconUrl: NOTIFY_ICON,
          title: "⚠️ Phishing risk detected",
          message: `This page looks suspicious.\nScore: ${data.score.toFixed(3)}`
        });
      } catch (_) {}

      await ensureContentScript(tabId);
      await sendMessageSafe(tabId, { type: "SHOW_WARNING", data });
    } else {
      await sendMessageSafe(tabId, { type: "HIDE_WARNING" });
    }
  } catch (e) {
    dbg("scan failed:", e && e.message ? e.message : e);
  }
});

/* -------- support EXPLAIN + BLOCK/UNBLOCK from popup/content -------- */
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    const cfg = await getCfg();

    // --- Explain current URL ---
    if (msg?.type === "EXPLAIN_URL" && isInjectable(msg.url)) {
      try {
        // determine which tab to query for features
        let tabId = sender?.tab?.id;
        if (!tabId) {
          const [active] = await chrome.tabs.query({ active: true, currentWindow: true });
          tabId = active?.id;
        }

        const contentFeatures = tabId ? await getContentFeatures(tabId) : {};
        const raw = await callApi("/explain", {
          url: msg.url,
          top_n: cfg.topN,
          content_features: contentFeatures,
          analysis_mode: cfg.analysisMode
        });

        // normalize for popup UI
        const scoreFinal = Number(raw.score_final ?? raw.score ?? 0);
        const labelFinal = Number(raw.label_final ?? raw.label ?? 0);
        const data = { ...raw, score: scoreFinal, label: labelFinal };

        sendResponse({ ok: true, data });
        return;
      } catch (e) {
        sendResponse({ ok: false, error: e && e.message ? e.message : "API error" });
        return;
      }
    }

    // --- Block current domain (from banner or popup) ---
    if (msg?.type === "BLOCK_CURRENT_DOMAIN" && msg.url) {
      const rd = rootDomain(msg.url);
      const list = Array.isArray(cfg.blockList) ? cfg.blockList.slice() : [];
      if (rd && !list.includes(rd)) list.push(rd);
      await chrome.storage.sync.set({ ...cfg, blockList: list });

      // If we know the tab, show the block overlay immediately
      const tabId = sender?.tab?.id;
      if (tabId) {
        await ensureContentScript(tabId);
        await sendMessageSafe(tabId, { type: "SHOW_BLOCK" });
      }
      sendResponse?.({ ok: true, added: rd });
      return;
    }

    // --- Unblock by current page URL (from banner/popup "Unblock for now") ---
    if (msg?.type === "REQUEST_UNBLOCK_DOMAIN" && msg.url) {
      const rd = rootDomain(msg.url);
      const list = Array.isArray(cfg.blockList) ? cfg.blockList.slice() : [];
      const idx = list.indexOf(rd);
      if (idx >= 0) list.splice(idx, 1);
      await chrome.storage.sync.set({ ...cfg, blockList: list });

      const tabId = sender?.tab?.id;
      if (tabId) await sendMessageSafe(tabId, { type: "HIDE_BLOCK" });

      sendResponse?.({ ok: true, removed: rd });
      return;
    }

    // --- Unblock by explicit domain (for Options/Popup manager) ---
    if (msg?.type === "UNBLOCK_BY_DOMAIN" && msg.domain) {
      const rd = (msg.domain || "").toLowerCase();
      const list = Array.isArray(cfg.blockList) ? cfg.blockList.slice() : [];
      const idx = list.indexOf(rd);
      if (idx >= 0) list.splice(idx, 1);
      await chrome.storage.sync.set({ ...cfg, blockList: list });
      sendResponse?.({ ok: true, removed: rd });
      return;
    }

    // Fallback
    sendResponse({ ok: false, error: "unhandled message" });
  })();

  return true; // keep channel for async sendResponse (IMPORTANT for MV3)
});
