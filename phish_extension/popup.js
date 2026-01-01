// popup.js — PhishGuard (FYP) — popup controller (friendly UX + feedback + Safe List + Block/Unblock + Analysis Mode + Context-aware formula)

const $ = (id) => document.getElementById(id);

/** Update status bar with optional type (ok | warn | err) */
function setStatus(msg, type = "") {
  const el = $("status");
  el.textContent = msg || "";
  el.className = "status " + (type || "");
}

/** Holds the latest API result for feedback payloads */
let lastResult = null;

/** Track which action user ran last: "scan" | "explain" */
let lastAction = "scan";

/** Get active tab URL (http/https only downstream) */
async function getActiveUrl() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    return tab?.url || "";
  } catch {
    return "";
  }
}

/** Read all saved settings */
async function getCfg() {
  return new Promise((r) => chrome.storage.sync.get(null, r));
}

/** Keep only valid http/https URLs; empty string otherwise */
function sanitizeHttpUrl(u) {
  try {
    if (!u) return "";
    const url = new URL(u);
    return /^https?:$/.test(url.protocol) ? url.toString() : "";
  } catch { return ""; }
}

/* ---------------- Safe tab messaging helpers ---------------- */

async function getActiveTabIdAndUrl() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    return { id: tab?.id, url: tab?.url || "" };
  } catch {
    return { id: undefined, url: "" };
  }
}

function isHttpUrl(u) {
  try { const x = new URL(u); return /^https?:$/.test(x.protocol); } catch { return false; }
}

/* ---------------- Root-domain helper (matches background/options logic) ---------------- */

function toRootDomain(input) {
  try {
    const url = new URL(input);
    const host = url.hostname.toLowerCase();
    const parts = host.split(".");
    if (parts.length <= 2) return host;
    const sld = new Set(["co","com","org","net","gov","edu"]);
    return sld.has(parts[parts.length - 2]) && parts.length >= 3
      ? parts.slice(-3).join(".")
      : parts.slice(-2).join(".");
  } catch { return ""; }
}

/* ---------------- API wrapper ---------------- */

async function callApi(path, body) {
  const cfg = await getCfg();
  const headers = { "Content-Type": "application/json" };
  if (cfg.apiKey) headers["x-api-key"] = cfg.apiKey;

  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), 5000);
  try {
    const res = await fetch(`${cfg.apiUrl}${path}`, {
      method: "POST",
      headers,
      body: JSON.stringify(body || {}),
      signal: ctrl.signal
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.json();
  } finally {
    clearTimeout(t);
  }
}

/* ---------------- Collect content features from the active tab (safe) ---------------- */

async function getActiveTabFeatures() {
  const { id, url } = await getActiveTabIdAndUrl();
  if (!id || !isHttpUrl(url)) return {}; // do not message restricted pages

  return await new Promise((resolve) => {
    chrome.tabs.sendMessage(id, { type: "GET_CONTENT_FEATURES" }, (res) => {
      const err = chrome.runtime.lastError; // swallow
      if (err || !res || !res.ok) return resolve({});
      resolve(res.features || {});
    });
  });
}

/** Toggle UI busy state while scanning/explaining */
function setBusy(busy) {
  $("scan").disabled = busy;
  $("explain").disabled = busy;
  $("summary").setAttribute("aria-busy", busy ? "true" : "false");
}

/* ---------------- Render summary (prefer blended score_final/label_final) ---------------- */

function renderSummary(data) {
  const sum = $("summary");
  const pill = $("labelPill");
  const scoreVal = $("scoreVal");
  const thrVal = $("thrVal");
  const latVal = $("latVal");

  const finalLabelNum = Number.isFinite(Number(data.label_final))
    ? Number(data.label_final)
    : Number(data.label || 0);

  const finalScoreNum = Number.isFinite(Number(data.score_final))
    ? Number(data.score_final)
    : Number(data.score || 0);

  const finalLabelText = finalLabelNum === 1 ? "phishing" : "legit";

  pill.textContent = finalLabelText;
  pill.className = "pill " + (finalLabelText === "phishing" ? "bad" : "ok");
  scoreVal.textContent = finalScoreNum.toFixed(3);
  thrVal.textContent = Number(data.threshold ?? 0.45).toFixed(2);
  latVal.textContent = (data.latency_ms ?? 0) + " ms";

  const uf = data.user_friendly || {};
  const mode = (data.analysis_mode_used || data.analysis_mode || "both").toLowerCase();

  const a = Number.isFinite(Number(data.content_alpha))
    ? Number(data.content_alpha)
    : 0.7;
  const b = 1 - a;

  const model   = Number(data.score_model ?? NaN);
  const content = Number(data.score_content ?? NaN);
  const haveModel   = Number.isFinite(model);
  const haveContent = Number.isFinite(content);

  const contextBonus = Number(data.context_bonus ?? 0);
  const haveCtx = Number.isFinite(contextBonus) && contextBonus > 0;

  const modeLabel =
    mode === "url" ? "(URL-only)" :
    mode === "content" ? "(Content-only)" :
    "(model+content)";

  const headline = uf.headline ? `${uf.headline} ${modeLabel}` : `Scan complete ${modeLabel}`;
  setStatus(headline, finalLabelNum === 1 ? "warn" : "ok");

  const finalTxt = finalScoreNum.toFixed(3);

  if (mode === "url") {
    const modelTxt = haveModel ? model.toFixed(3) : "—";
    const ctxTxt = haveCtx ? contextBonus.toFixed(3) : "0.000";

    const breakdown = haveCtx
      ? `Final: ${finalTxt}\nModel: ${modelTxt}\nContext bonus: -${ctxTxt}`
      : `Final: ${finalTxt}\nModel: ${modelTxt}`;

    scoreVal.title = breakdown;
    const statusEl = $("status");
    if (statusEl) statusEl.title = breakdown;

    setStatus(
      haveCtx
        ? `${headline} — model(${modelTxt}) − ${ctxTxt} → ${finalTxt}`
        : `${headline} — model(${modelTxt}) → ${finalTxt}`,
      finalLabelNum === 1 ? "warn" : "ok"
    );
  } else if (mode === "content") {
    const contentTxt = haveContent ? content.toFixed(3) : "—";
    const ctxTxt = haveCtx ? contextBonus.toFixed(3) : "0.000";

    const breakdown = haveCtx
      ? `Final: ${finalTxt}\nContent: ${contentTxt}\nContext bonus: -${ctxTxt}`
      : `Final: ${finalTxt}\nContent: ${contentTxt}`;

    scoreVal.title = breakdown;
    const statusEl = $("status");
    if (statusEl) statusEl.title = breakdown;

    setStatus(
      haveCtx
        ? `${headline} — content(${contentTxt}) − ${ctxTxt} → ${finalTxt}`
        : `${headline} — content(${contentTxt}) → ${finalTxt}`,
      finalLabelNum === 1 ? "warn" : "ok"
    );
  } else {
    const modelTxt   = haveModel   ? model.toFixed(3)   : "—";
    const contentTxt = haveContent ? content.toFixed(3) : "—";
    const ctxTxt     = haveCtx     ? contextBonus.toFixed(3) : "0.000";

    const breakdown = haveCtx
      ? `Final: ${finalTxt}\nModel: ${modelTxt}\nContent: ${contentTxt}\nContext bonus: -${ctxTxt}`
      : `Final: ${finalTxt}\nModel: ${modelTxt}\nContent: ${contentTxt}`;

    scoreVal.title = breakdown;
    const statusEl = $("status");
    if (statusEl) statusEl.title = breakdown;

    setStatus(
      haveCtx
        ? `${headline} — ${a.toFixed(1)}×model(${modelTxt}) + ${b.toFixed(1)}×content(${contentTxt}) − ${ctxTxt} → ${finalTxt}`
        : `${headline} — ${a.toFixed(1)}×model(${modelTxt}) + ${b.toFixed(1)}×content(${contentTxt}) → ${finalTxt}`,
      finalLabelNum === 1 ? "warn" : "ok"
    );
  }

  sum.hidden = false;
}

/* ---------------- Reasons rendering ---------------- */

function levelToClass(level) {
  const v = (level || "").toString().toLowerCase().trim();
  if (v === "high" ) return "high";
  if (v === "med"  || v === "medium") return "medium";
  if (v === "low"  ) return "low";
  return "";
}

/** Render friendly bullets (Scan) */
function renderBullets(uf, container, list, maxItems = 3) {
  const items = [];
  if (uf?.bullets?.length) {
    uf.bullets.slice(0, maxItems).forEach(b => {
      items.push({ text: b.hint ? `${b.text} — ${b.hint}` : b.text, level: b.level });
    });
    if (uf.tips?.length) uf.tips.slice(0, 2).forEach(t => items.push({ text: `Tip: ${t}`, level: "low" }));
  }
  if (!items.length) return false;

  list.innerHTML = "";
  items.forEach(({text, level}) => {
    const li = document.createElement("li");
    li.textContent = text;
    const cls = levelToClass(level);
    if (cls) li.classList.add(cls);
    list.appendChild(li);
  });

  // Optional: if you have a title element inside #reasons, set it
  const title = container.querySelector?.(".reasons-title");
  if (title) title.textContent = "Why flagged?";

  container.hidden = false;
  return true;
}

/** Render SHAP contributors with simple bars (Explain) */
function renderShap(topContribs, container, list) {
  if (!Array.isArray(topContribs) || !topContribs.length) return false;

  // compute normalization for bar widths
  const mags = topContribs.map(c => Math.abs(Number(c.shap_value ?? c.impact ?? 0)));
  const max = Math.max(...mags, 1e-9);

  list.innerHTML = "";
  topContribs.forEach((c) => {
    const li = document.createElement("li");
    const name = c.feature || "feature";
    const dir  = (c.direction || "").includes("↑") ? "up" : "down";
    const width = Math.min(100, Math.max(0, Math.round((Math.abs(Number(c.shap_value ?? c.impact ?? 0)) / max) * 100)));

    li.innerHTML = `
      <div class="shaprow ${dir}">
        <div class="shapname">${name} <em>${dir === "up" ? "(pushes phishing ↑)" : "(pushes safe ↓)"}</em></div>
        <div class="bar"><i style="width:${width}%"></i></div>
      </div>
    `;
    list.appendChild(li);
  });

  const title = container.querySelector?.(".reasons-title");
  if (title) title.textContent = "Model explanation (SHAP)";

  container.hidden = false;
  return true;
}

function renderReasons(data) {
  const container = $("reasons");
  const list = $("reasonsList");
  list.innerHTML = "";
  container.hidden = true;

  const uf = data.user_friendly || {};
  const tc = data.top_contributors || [];
  const maxItems = Number(data.top_n_used ?? 3);

  // Prefer SHAP for Explain; Bullets for Scan
  if (lastAction === "explain") {
    if (renderShap(tc, container, list)) {
      // optionally append a few friendly bullets below SHAP
      if (uf?.bullets?.length) {
        const hr = document.createElement("hr");
        hr.style.border = "0";
        hr.style.borderTop = "1px solid var(--border)";
        hr.style.margin = "8px 0";
        list.appendChild(hr);

        // append bullets after the hr
        uf.bullets.slice(0, maxItems).forEach(b => {
          const li = document.createElement("li");
          li.textContent = b.hint ? `${b.text} — ${b.hint}` : b.text;
          const cls = levelToClass(b.level);
          if (cls) li.classList.add(cls);
          list.appendChild(li);
        });
      }
      return;
    }
    // if no SHAP, fall back to bullets
    if (renderBullets(uf, container, list, maxItems)) return;
  } else {
    // Scan path: show friendly bullets first
    if (renderBullets(uf, container, list, maxItems)) return;
    // if no bullets, fall back to SHAP
    if (renderShap(tc, container, list)) return;
  }

  // If neither available, try raw reasons or hide
  const raw = data.reasons || [];
  if (raw.length) {
    raw.slice(0, maxItems).forEach((t) => {
      const li = document.createElement("li");
      li.textContent = t;
      list.appendChild(li);
    });
    container.hidden = false;
  } else {
    container.hidden = true;
  }
}

/** Show raw JSON in the debug pane */
function renderRaw(data) {
  $("raw").textContent = JSON.stringify(data, null, 2);
}

/** Toggle raw JSON view */
function toggleRaw() {
  const raw = $("raw");
  const btn = $("toggleRaw");
  const now = raw.hidden;
  raw.hidden = !now;
  btn.setAttribute("aria-expanded", String(now));
}

/* ---------------- Feedback ---------------- */

/** Reveal feedback box after successful API response */
function showFeedbackUI() {
  const box = $("feedbackBox");
  if (box) box.hidden = false;
}

/** Send user feedback to /feedback (0=safe, 1=phishing) */
async function sendFeedback(user_label) {
  try {
    const currentUrl = $("url")?.textContent || "";
    const url = sanitizeHttpUrl(currentUrl) || sanitizeHttpUrl(await getActiveUrl());

    const payload = {
      url,
      user_label, // 0 = Looks Safe, 1 = Looks Phishing
      score_model:   lastResult?.score_model ?? lastResult?.score ?? null,
      score_content: lastResult?.score_content ?? null,
      score_final:   lastResult?.score_final ?? null,
      label_final:   lastResult?.label_final ?? lastResult?.label ?? null,
      notes:         $("fbNote")?.value || ""
    };

    await callApi("/feedback", payload);
    setStatus("Thanks! Feedback saved ✓", "ok");
  } catch (e) {
    setStatus("Could not save feedback.", "err");
  }
}

/* ---------------- Safe List (Add current site) ---------------- */

async function addCurrentToSafeList() {
  try {
    const activeUrl = sanitizeHttpUrl(await getActiveUrl());
    if (!activeUrl) { setStatus("No web page.", "err"); return; }
    const rd = toRootDomain(activeUrl);
    if (!rd) { setStatus("Bad URL.", "err"); return; }

    const cfg = await new Promise(r => chrome.storage.sync.get(null, r));
    const list = Array.isArray(cfg.safeList) ? cfg.safeList.slice() : [];
    if (!list.includes(rd)) list.push(rd);
    await new Promise(r => chrome.storage.sync.set({ ...cfg, safeList: list }, r));

    setStatus(`Added ${rd} to Safe List ✓`, "ok");

    const { id } = await getActiveTabIdAndUrl();
    if (id) {
      chrome.tabs.sendMessage(id, { type: "HIDE_WARNING" }, () => { const _ = chrome.runtime.lastError; });
    }
  } catch {
    setStatus("Could not add.", "err");
  }
}

/* ---------------- Block / Unblock current site ---------------- */

async function blockCurrentSite() {
  try {
    const activeUrl = sanitizeHttpUrl(await getActiveUrl());
    if (!activeUrl) { setStatus("No web page.", "err"); return; }

    await chrome.runtime.sendMessage({ type: "BLOCK_CURRENT_DOMAIN", url: activeUrl });
    setStatus("Site blocked ✓", "ok");

    // Show block overlay immediately on the active tab
    const { id } = await getActiveTabIdAndUrl();
    if (id) {
      chrome.tabs.sendMessage(id, { type: "SHOW_BLOCK" }, () => { const _ = chrome.runtime.lastError; });
    }
  } catch {
    setStatus("Could not block.", "err");
  }
}

async function unblockCurrentSite() {
  try {
    const activeUrl = sanitizeHttpUrl(await getActiveUrl());
    if (!activeUrl) { setStatus("No web page.", "err"); return; }

    await chrome.runtime.sendMessage({ type: "REQUEST_UNBLOCK_DOMAIN", url: activeUrl });
    setStatus("Site unblocked ✓", "ok");

    // Hide block overlay on the active tab
    const { id } = await getActiveTabIdAndUrl();
    if (id) {
      chrome.tabs.sendMessage(id, { type: "HIDE_BLOCK" }, () => { const _ = chrome.runtime.lastError; });
    }
  } catch {
    setStatus("Could not unblock.", "err");
  }
}

/* ---------------- Handlers: Scan / Explain (send content_features + analysis_mode + top_n) ---------------- */

async function handleScan(url) {
  lastAction = "scan";
  setStatus("Scanning…");
  setBusy(true);
  try {
    const contentFeatures = await getActiveTabFeatures();
    const cfg = await getCfg(); // get Top-N + analysisMode
    const data = await callApi("/score", {
      url,
      content_features: contentFeatures,
      top_n: cfg.topN,
      analysis_mode: cfg.analysisMode
    });
    lastResult = data;
    renderSummary(data);
    renderReasons(data);
    renderRaw(data);
    showFeedbackUI();
  } catch (e) {
    setStatus("Scan failed", "err");
  } finally {
    setBusy(false);
  }
}

async function handleExplain(url) {
  lastAction = "explain";
  setStatus("Explaining…");
  setBusy(true);
  try {
    const contentFeatures = await getActiveTabFeatures();
    const cfg = await getCfg(); // get Top-N + analysisMode
    const data = await callApi("/explain", {
      url,
      content_features: contentFeatures,
      top_n: cfg.topN,
      analysis_mode: cfg.analysisMode
    });
    lastResult = data;
    renderSummary(data);
    renderReasons(data);
    renderRaw(data);
    showFeedbackUI();
  } catch (e) {
    setStatus("Explain failed", "err");
  } finally {
    setBusy(false);
  }
}

/* ---------------- Wire-up ---------------- */

document.addEventListener("DOMContentLoaded", async () => {
  $("openOptions").addEventListener("click", () => chrome.runtime.openOptionsPage());
  $("toggleRaw").addEventListener("click", toggleRaw);

  // Feedback buttons
  const fbSafeBtn  = $("fbSafe");
  const fbPhishBtn = $("fbPhish");
  if (fbSafeBtn)  fbSafeBtn.addEventListener("click", () => sendFeedback(0));
  if (fbPhishBtn) fbPhishBtn.addEventListener("click", () => sendFeedback(1));

  // Quick Safe List
  const addBtn = $("addToSafe");
  if (addBtn) addBtn.addEventListener("click", addCurrentToSafeList);

  // Block / Unblock
  const blockBtn = $("blockSite");
  const unblockBtn = $("unblockSite");
  if (blockBtn)   blockBtn.addEventListener("click", blockCurrentSite);
  if (unblockBtn) unblockBtn.addEventListener("click", unblockCurrentSite);

  const activeUrl = sanitizeHttpUrl(await getActiveUrl());
  $("url").textContent = activeUrl || "(no web page)";
  $("url").title = activeUrl;

  // If not http(s), disable actions to avoid messaging restricted pages
  if (!activeUrl) {
    setStatus("Not a web page (cannot inject).", "warn");
    $("scan").disabled = true;
    $("explain").disabled = true;
    return;
  }

  $("scan").addEventListener("click", async () => {
    await handleScan(activeUrl);
  });

  $("explain").addEventListener("click", async () => {
    await handleExplain(activeUrl);
  });
});
