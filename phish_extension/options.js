// PhishGuard Options Controller (MV3)
// - Loads/saves settings to chrome.storage.sync
// - Validates API URL (http/https only)
// - Tests connectivity to /healthz with optional x-api-key
// - ✨ User Safe List (add/remove root domains)
// - ✨ Block List (add/remove/clear root domains)
// - ✨ Analysis Mode (url | content | both) with chip highlighting (no inline JS)
// - ✨ Admin-only Export Feedback: UI hidden for non-admins via /whoami; graceful 403 handling

const DEFAULTS = {
  apiUrl: "http://localhost:8000",
  apiKey: "123",
  autoScan: true,
  topN: 3,
  safeList: [],              // user-custom safe domains (root domains)
  analysisMode: "both",      // url | content | both
  blockList: []              // user-custom blocked domains (root domains)
};

const $ = (id) => document.getElementById(id);
const statusEl = $("status");

// ---------------- Status helper ----------------
function setStatus(msg, ok = true, ttl = 1500) {
  if (!statusEl) return;
  statusEl.textContent = msg || "";
  statusEl.className = "status " + (ok ? "ok" : "err");
  if (ttl) setTimeout(() => (statusEl.textContent = ""), ttl);
}

// ---------------- URL sanitize ----------------
function sanitizeUrl(url) {
  try {
    if (!url) return "";
    const u = new URL(url.trim());
    if (!/^https?:$/.test(u.protocol)) throw new Error();
    u.pathname = u.pathname.replace(/\/+$/, "");
    return u.toString();
  } catch {
    return "";
  }
}

// -------------- Domain → root helper --------------
function toRootDomain(input) {
  try {
    let v = (input || "").trim();
    if (!v) return "";
    if (!/^[a-z]+:\/\//i.test(v)) v = "http://" + v; // allow bare domains
    const host = new URL(v).hostname.toLowerCase();
    const parts = host.split(".");
    if (parts.length <= 2) return host;
    const sld = new Set(["co","com","org","net","gov","edu","ac"]);
    return sld.has(parts[parts.length - 2]) && parts.length >= 3
      ? parts.slice(-3).join(".")
      : parts.slice(-2).join(".");
  } catch {
    return "";
  }
}

// ============ Safe List ============
function renderSafeList(list = []) {
  const ul = $("safeList");
  if (!ul) return;
  ul.innerHTML = "";
  list.forEach((domain, i) => {
    const li = document.createElement("li");
    li.className = "chip";
    li.textContent = domain;

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "chip-x";
    btn.title = "Remove";
    btn.textContent = "✕";
    btn.addEventListener("click", () => removeSafeAt(i));

    li.appendChild(btn);
    ul.appendChild(li);
  });
}

function addSafe() {
  const input = $("safeInput");
  if (!input) return;
  const rd = toRootDomain(input.value);
  if (!rd) { setStatus("Enter a valid domain.", false, 2500); return; }

  chrome.storage.sync.get(DEFAULTS, (cfg) => {
    const list = Array.isArray(cfg.safeList) ? cfg.safeList.slice() : [];
    if (list.includes(rd)) {
      setStatus("Already in Safe List.", true);
      input.value = "";
      return;
    }
    list.push(rd);
    chrome.storage.sync.set({ ...cfg, safeList: list }, () => {
      renderSafeList(list);
      input.value = "";
      setStatus("Added ✓", true);
    });
  });
}

function removeSafeAt(idx) {
  chrome.storage.sync.get(DEFAULTS, (cfg) => {
    const list = (cfg.safeList || []).slice();
    if (idx < 0 || idx >= list.length) return;
    list.splice(idx, 1);
    chrome.storage.sync.set({ ...cfg, safeList: list }, () => {
      renderSafeList(list);
      setStatus("Removed ✓", true);
    });
  });
}

// ============ Block List ============
function renderBlockList(list = []) {
  const ul = $("blockList");
  if (!ul) return;
  ul.innerHTML = "";
  list.forEach((domain, i) => {
    const li = document.createElement("li");
    li.className = "chip";
    li.textContent = domain;

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "chip-x";
    btn.title = "Remove";
    btn.textContent = "✕";
    btn.addEventListener("click", () => removeBlockAt(i));

    li.appendChild(btn);
    ul.appendChild(li);
  });
}

function addBlock() {
  const input = $("blockInput");
  if (!input) return;
  const rd = toRootDomain(input.value);
  if (!rd) { setStatus("Enter a valid domain.", false, 2500); return; }

  chrome.storage.sync.get(DEFAULTS, (cfg) => {
    const list = Array.isArray(cfg.blockList) ? cfg.blockList.slice() : [];
    if (list.includes(rd)) {
      setStatus("Already in Block List.", true);
      input.value = "";
      return;
    }
    list.push(rd);
    chrome.storage.sync.set({ ...cfg, blockList: list }, () => {
      renderBlockList(list);
      input.value = "";
      setStatus("Blocked ✓", true);
    });
  });
}

function removeBlockAt(idx) {
  chrome.storage.sync.get(DEFAULTS, (cfg) => {
    const list = (cfg.blockList || []).slice();
    if (idx < 0 || idx >= list.length) return;
    list.splice(idx, 1);
    chrome.storage.sync.set({ ...cfg, blockList: list }, () => {
      renderBlockList(list);
      setStatus("Removed ✓", true);
    });
  });
}

// -------------- Analysis Mode chips --------------
function wireAnalysisModeChips() {
  const pairs = [
    { chip: $("chipUrl"),     radio: $("amUrl") },
    { chip: $("chipContent"), radio: $("amContent") },
    { chip: $("amBoth"),    radio: $("amBoth") }
  ];

  const update = () => {
    pairs.forEach(({ chip, radio }) => {
      if (!chip || !radio) return;
      chip.classList.toggle("active", !!radio.checked);
    });
  };

  pairs.forEach(({ chip, radio }) => {
    if (!chip || !radio) return;
    chip.addEventListener("click", (e) => {
      if (e.target && e.target.tagName === "INPUT") return;
      radio.checked = true;
      update();
    });
    radio.addEventListener("change", update);
  });

  update();
}

// ---------------- Admin role detection ----------------
async function detectAndHideNonAdminExport() {
  const row = $("exportRow");
  if (!row) return;

  try {
    const cfg = await new Promise(r => chrome.storage.sync.get(null, r));
    const base = (cfg.apiUrl || "").replace(/\/+$/, "");
    if (!base) { row.style.display = "none"; return; }

    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 4000);
    const headers = cfg.apiKey ? { "x-api-key": cfg.apiKey } : undefined;
    const res = await fetch(`${base}/whoami`, { headers, signal: ctrl.signal });
    clearTimeout(timer);

    if (!res.ok) { row.style.display = "none"; return; }
    const json = await res.json().catch(() => ({}));
    if (json && json.role === "admin") {
      row.style.display = ""; // show for admins
    } else {
      row.style.display = "none";
    }
  } catch {
    const row = $("exportRow");
    if (row) row.style.display = "none";
  }
}

// ---------------- Export Feedback (admin-only) ----------------
async function exportFeedbackCsv() {
  setStatus("Exporting…", true, 0);

  const cfg = await new Promise((r) => chrome.storage.sync.get(null, r));
  const base = (cfg.apiUrl || "").replace(/\/+$/, "");
  if (!base) { setStatus("Invalid API URL.", false, 2500); return; }

  const from = ($("fbFrom")?.value || "").trim();
  const to   = ($("fbTo")?.value || "").trim();
  const limV = ($("fbLimit")?.value || "").trim();

  const qs = [];
  if (from) qs.push("from=" + encodeURIComponent(from)); // YYYY-MM-DD
  if (to)   qs.push("to="   + encodeURIComponent(to));
  if (limV && /^\d+$/.test(limV)) qs.push("limit=" + limV);

  const url = `${base}/feedback/export.csv${qs.length ? "?" + qs.join("&") : ""}`;

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 10000);
  try {
    const headers = cfg.apiKey ? { "x-api-key": cfg.apiKey } : undefined;
    const res = await fetch(url, { method: "GET", headers, signal: ctrl.signal });
    clearTimeout(timer);

    if (res.status === 403) {
      setStatus("Not authorized (admin only).", false, 3000);
      return;
    }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);

    const blob = await res.blob();
    let fname = "feedback.csv";
    const cd = res.headers.get("Content-Disposition") || "";
    const m = /filename="?([^"]+)"?/i.exec(cd);
    if (m && m[1]) fname = m[1];

    const blobUrl = URL.createObjectURL(blob);

    if (chrome.downloads && chrome.downloads.download) {
      chrome.downloads.download({ url: blobUrl, filename: fname, saveAs: true }, () => {
        URL.revokeObjectURL(blobUrl);
      });
    } else {
      const a = document.createElement("a");
      a.href = blobUrl; a.download = fname;
      document.body.appendChild(a); a.click(); a.remove();
      URL.revokeObjectURL(blobUrl);
    }

    setStatus("Downloaded ✓", true, 2000);
  } catch {
    clearTimeout(timer);
    setStatus("Export failed.", false, 3000);
  }
}

// ---------------- Core settings ----------------
function load() {
  chrome.storage.sync.get(DEFAULTS, (cfg) => {
    $("apiUrl").value = cfg.apiUrl || DEFAULTS.apiUrl;
    $("apiKey").value = cfg.apiKey || "";
    $("autoScan").checked = !!cfg.autoScan;
    $("topN").value = Number.isFinite(cfg.topN) ? cfg.topN : DEFAULTS.topN;

    // set Analysis Mode radios
    const mode = (cfg.analysisMode || "both");
    $("amUrl").checked     = mode === "url";
    $("amContent").checked = mode === "content";
    $("amBoth").checked    = mode === "both";

    // Safe & Block lists
    renderSafeList(cfg.safeList || []);
    renderBlockList(cfg.blockList || []);

    // sync chip highlight once radios are set
    wireAnalysisModeChips();

    // admin export visibility
    detectAndHideNonAdminExport();
  });
}

function currentConfigFromForm() {
  const apiUrl = sanitizeUrl($("apiUrl").value);
  const apiKey = ($("apiKey").value || "").trim();
  const autoScan = $("autoScan").checked;
  const topNraw = parseInt(($("topN").value || "3"), 10);
  const topN = Math.max(1, Math.min(10, Number.isFinite(topNraw) ? topNraw : 3));

  const analysisMode =
    $("amUrl").checked ? "url" :
    $("amContent").checked ? "content" : "both";

  return { apiUrl, apiKey, autoScan, topN, analysisMode };
}

function validate(cfg) {
  if (!cfg.apiUrl) return "Invalid API URL. Use http:// or https://";
  return null;
}

function save(e) {
  e?.preventDefault();
  const cfgUpdate = currentConfigFromForm();
  const err = validate(cfgUpdate);
  if (err) { setStatus(err, false, 2500); return; }

  chrome.storage.sync.get(DEFAULTS, (cfg) => {
    const next = { ...cfg, ...cfgUpdate }; // keep safeList/blockList
    chrome.storage.sync.set(next, () => {
      if (chrome.runtime.lastError) {
        setStatus("Save failed.", false, 2500);
        return;
      }
      setStatus("Saved ✓", true);
      // re-check admin visibility in case API URL/key changed
      detectAndHideNonAdminExport();
    });
  });
}

function resetToDefaults() {
  chrome.storage.sync.set(DEFAULTS, () => {
    $("apiUrl").value = DEFAULTS.apiUrl;
    $("apiKey").value = DEFAULTS.apiKey;
    $("autoScan").checked = DEFAULTS.autoScan;
    $("topN").value = DEFAULTS.topN;

    $("amUrl").checked = false;
    $("amContent").checked = false;
    $("amBoth").checked = true; // default = both

    renderSafeList(DEFAULTS.safeList);
    renderBlockList(DEFAULTS.blockList);

    wireAnalysisModeChips();
    detectAndHideNonAdminExport();
    setStatus("Reset to defaults.", true);
  });
}

function toggleKeyVisibility() {
  const el = $("apiKey");
  if (!el) return;
  el.type = el.type === "password" ? "text" : "password";
}

async function testConnection() {
  setStatus("Testing…", true, 0);
  const cfg = currentConfigFromForm();
  const err = validate(cfg);
  if (err) { setStatus(err, false, 2500); return; }

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 4000);
  try {
    const res = await fetch(`${cfg.apiUrl}/healthz`, {
      method: "GET",
      headers: cfg.apiKey ? { "x-api-key": cfg.apiKey } : undefined,
      signal: ctrl.signal
    });
    clearTimeout(timer);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const json = await res.json().catch(() => ({}));
    if (json && (json.status === "ok" || json.model_loaded !== undefined)) {
      setStatus("API reachable ✓", true);
    } else {
      setStatus("Connected, unexpected response.", false, 3000);
    }
  } catch {
    clearTimeout(timer);
    setStatus("Cannot reach API.", false, 2500);
  }
}

// ---------------- Wire up UI ----------------
document.addEventListener("DOMContentLoaded", () => {
  load();
  $("save")?.addEventListener("click", save);
  $("form")?.addEventListener("submit", save);
  $("reset")?.addEventListener("click", resetToDefaults);
  $("toggleKey")?.addEventListener("click", toggleKeyVisibility);
  $("test")?.addEventListener("click", testConnection);

  // Safe List wiring
  $("addSafe")?.addEventListener("click", addSafe);
  $("safeInput")?.addEventListener("keydown", (e) => { if (e.key === "Enter") addSafe(); });

  // Block List wiring
  $("addBlock")?.addEventListener("click", addBlock);
  $("blockInput")?.addEventListener("keydown", (e) => { if (e.key === "Enter") addBlock(); });

  // Export Feedback wiring (admin-only; button hidden for non-admins)
  $("fbExport")?.addEventListener("click", exportFeedbackCsv);
});
