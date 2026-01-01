// content.js — PhishGuard (FYP) — production-ready content script
// Dark theme + Safe List + Block site + full-page blocker + Explain popover
(() => {
  // Prevent double execution
  if (window.__PHISHGUARD_CONTENT_LOADED__) return;
  window.__PHISHGUARD_CONTENT_LOADED__ = true;

  // --- Safe runtime messaging (prevents "Extension context invalidated") ---
  function sendRuntimeMessageSafe(msg, cb) {
    try {
      if (!chrome?.runtime?.id) return cb?.({ ok: false, reason: "no-runtime" });
      chrome.runtime.sendMessage(msg, (res) => {
        const _ = chrome.runtime.lastError; // always consume
        cb?.(res || { ok: true });
      });
    } catch {
      cb?.({ ok: false, reason: "exception" });
    }
  }

  // Module state
  let host = null;       // shadow host <div> for top banner
  let root = null;       // shadow root
  let els  = null;       // { wrap, score, btnExplain, btnSafe, btnBlock, btnClose, popover }
  let explainBusy = false;
  let explainTimer = null;  // throttle for Explain requests
  let blockHost = null;     // full-screen block overlay host (shadow)

  // After successful add, keep the banner for this long (ms). Set 0 to never auto-hide.
  const SUCCESS_AUTO_HIDE_MS = 1800;

  // Small utility
  const on = (el, ev, fn, opts) => el && el.addEventListener(ev, fn, opts);

  // Ask background for an explanation (debounced; always safe-return)
  function safeSendExplain(url, cb) {
    if (explainBusy) return;
    explainBusy = true;
    clearTimeout(explainTimer);
    explainTimer = setTimeout(() => { explainBusy = false; }, 600);
    sendRuntimeMessageSafe({ type: "EXPLAIN_URL", url }, (res) => {
      const ok = res && res.ok;
      cb(ok ? res.data : null);
    });
  }

  // Compare two URLs by host
  function sameHost(a, b) {
    try { return new URL(a).host === new URL(b).host; } catch { return true; }
  }

  // ---- Root-domain helper (keeps behavior aligned with popup/background/options) ----
  function toRootDomain(input) {
    try {
      const url = new URL(input);
      const h = url.hostname.toLowerCase();
      const p = h.split(".");
      if (p.length <= 2) return h;
      const sld = new Set(["co","com","org","net","gov","edu"]);
      return sld.has(p[p.length - 2]) && p.length >= 3
        ? p.slice(-3).join(".")
        : p.slice(-2).join(".");
    } catch { return ""; }
  }

  // Collect lightweight, privacy-safe content features from the page
  function collectContentFeatures() {
    const doc = document;
    const origin = location.origin;
    const host = location.host.toLowerCase();

    const pageText = (doc.body?.innerText || "").toLowerCase();

    const hasPwd = !!doc.querySelector('input[type="password"]');
    const hasLoginWords = /\blogin\b|\bsign ?in\b|\bpassword\b|\bverify\b|\bupdate\b/.test(pageText);
    const has_login_form = hasPwd || hasLoginWords;

    let external_forms = false;
    doc.querySelectorAll("form[action]").forEach(f => {
      try {
        const action = f.getAttribute("action");
        if (!action) return;
        const abs = new URL(action, origin).href;
        if (!sameHost(abs, origin)) external_forms = true;
      } catch {}
    });

    const links = [...doc.querySelectorAll("a[href]")].map(a => a.getAttribute("href"));
    let totalLinks = 0, externalLinks = 0;
    links.forEach(h => {
      try {
        const abs = new URL(h, origin).href;
        if (/^https?:/i.test(abs)) {
          totalLinks++;
          if (!sameHost(abs, origin)) externalLinks++;
        }
      } catch {}
    });
    const external_ratio = totalLinks ? externalLinks / totalLinks : 0;
    const many_external_links = external_ratio > 0.35;

    const iframe_count = document.querySelectorAll("iframe").length;
    const data_uri_images = [...document.images].filter(img => (img.src || "").startsWith("data:")).length;

    let favicon_external = false;
    const fav = document.querySelector('link[rel~="icon"]');
    if (fav && fav.href) {
      try {
        const abs = new URL(fav.href, origin).href;
        favicon_external = !sameHost(abs, origin);
      } catch {}
    }

    const scripts = [...document.scripts].map(s => s.src || s.textContent || "");
    const obfusPattern = /(eval\(|atob\(|Function\(|fromCharCode\(|unescape\()/i;
    const longHex = /[A-Fa-f0-9]{80,}/;
    const script_obfuscation = scripts.some(s => obfusPattern.test(s) || longHex.test(s));

    const brandList = ["paypal","apple","google","microsoft","amazon","facebook","instagram","bank","wallet"];
    const brand_mentions = brandList.filter(b => pageText.includes(b)).slice(0, 5);
    const brand_mismatch = brand_mentions.some(b => !host.includes(b));

    const features = {
      has_login_form,
      external_forms,
      many_external_links,
      iframe_count,
      data_uri_images,
      favicon_external,
      script_obfuscation,
      brand_mismatch,
      brand_mentions,
      total_links: totalLinks,
      external_links: externalLinks,
      external_ratio: Number(external_ratio.toFixed(2))
    };

    // Cache for subsequent requests
    window.__PG_FEATURES__ = features;
    return features;
  }

  // ---- Add current page to Safe List (persist + confirmation UI, then optional auto-hide) ----
  async function addCurrentToSafeList(btn) {
    try {
      const rd = toRootDomain(location.href);
      if (!rd) return;
      const cfg = await new Promise(r => chrome.storage.sync.get(null, r));
      const list = Array.isArray(cfg.safeList) ? cfg.safeList.slice() : [];
      if (!list.includes(rd)) list.push(rd);
      await new Promise(r => chrome.storage.sync.set({ ...cfg, safeList: list }, r));

      // Visual confirmation on the banner
      const ui = els || createUI();
      if (btn) {
        btn.textContent = "Added ✓";
        btn.setAttribute("aria-label", "Added to Safe List");
        btn.disabled = true;
      }
      const msgEl = ui.wrap.querySelector(".text");
      if (msgEl) msgEl.textContent = "Added to Safe List. This site won’t be warned next time.";
      ui.wrap.classList.add("added");       // success style
      ui.score.textContent = "saved";
      ui.score.classList.add("success");

      // Auto-hide after a short delay (set SUCCESS_AUTO_HIDE_MS = 0 to keep it)
      if (SUCCESS_AUTO_HIDE_MS > 0) {
        setTimeout(() => { removeUI(); }, SUCCESS_AUTO_HIDE_MS);
      }
    } catch {
      if (btn) { btn.textContent = "Try again"; btn.disabled = false; }
    }
  }

  // ---- Ask background to block the current domain, then show overlay immediately ----
  async function blockCurrentDomain() {
    await new Promise((resolve) => {
      sendRuntimeMessageSafe({ type: "BLOCK_CURRENT_DOMAIN", url: location.href }, () => resolve());
    });
    createBlockOverlay();
  }

  // Create the fixed warning bar UI (shadow DOM, accessible)
  function createUI() {
    if (els) return els;

    host = document.createElement("div");
    host.id = "phishguard-host";
    host.style.all = "initial";
    host.style.position = "fixed";
    host.style.top = "0";
    host.style.left = "0";
    host.style.right = "0";
    host.style.zIndex = "2147483647";

    root = host.attachShadow({ mode: "open" });

    const style = document.createElement("style");
    // Dark theme, matches popup palette
    style.textContent = `
      :host { all: initial; }
      .wrap {
        position: relative;
        font-family: system-ui, -apple-system, Segoe UI, Roboto, Arial, sans-serif;
        box-sizing: border-box;
        display: flex; align-items: center; gap: 10px;
        height: 48px; padding: 0 12px;
        background: linear-gradient(180deg, #121a2f 0%, #111827 100%);
        color: #e5e7eb;
        border-bottom: 1px solid #1f2937;
        box-shadow: 0 4px 12px rgba(0,0,0,.35);
      }
      .wrap::before {
        content: ""; position: absolute; inset: 0 0 0 0;
        background: linear-gradient(to right, rgba(248,113,113,.10), transparent 42%);
        pointer-events: none;
      }
      /* Success state after adding */
      .wrap.added {
        background: linear-gradient(180deg, #0f2a1a 0%, #0f1f17 100%);
        border-bottom-color: #14532d;
      }
      .wrap.added::before {
        background: linear-gradient(to right, rgba(34,197,94,.12), transparent 42%);
      }

      .icon { font-size: 16px; }
      .text { font-size: 14px; }
      .score {
        font-size: 12px;
        background: #12172a;
        border: 1px solid #1f2937;
        color: #e5e7eb;
        padding: 4px 10px; border-radius: 999px;
      }
      .score.success {
        background: #0f1f17;
        border-color: #14532d;
        color: #d1fae5;
      }

      .btn {
        font-size: 12px; line-height: 1;
        padding: 6px 10px; border-radius: 8px;
        background: #0b1220; color: #e5e7eb;
        border: 1px solid #1f2937; cursor: pointer;
        transition: filter .15s ease, box-shadow .15s ease, transform .02s ease;
      }
      .btn:hover { filter: brightness(1.12); }
      .btn:active { transform: translateY(0.5px); }
      .btn:focus-visible { outline: 2px solid #94a3b8; outline-offset: 2px; }
      .btn-safe { background:#0b1220; }
      .btn-safe:hover { background:#111827; }
      .btn-block { background:#3f1d1d; border-color:#7b1113; }
      .btn-block:hover { background:#7b1113; }

      .btn-close {
        background: transparent; color: #e5e7eb; border: 0; font-size: 18px;
        padding: 0 6px; cursor: pointer;
      }
      .btn-close:hover { opacity: .85; }
      .btn-close:focus-visible { outline: 2px solid #94a3b8; outline-offset: 2px; }

      .popover {
        position: absolute; top: 52px; right: 12px;
        font-size: 12px; background: #111827; color: #e5e7eb;
        border: 1px solid #1f2937;
        border-radius: 12px; padding: 12px 14px;
        box-shadow: 0 18px 40px rgba(0,0,0,.45);
        max-width: 440px; min-width: 240px; display: none;
        white-space: normal; line-height: 1.5;
      }
      .popover .title { font-weight: 700; margin-bottom: 8px; color:#e5e7eb; }
      .popover .item { margin: 4px 0; color:#e5e7eb; }
      .popover .item.high   { color: #f87171; }
      .popover .item.medium { color: #fbbf24; }
      .popover .item.low    { color: #9ca3af; }
      .popover .item.divider {
        margin-top: 8px; padding-top: 8px;
        border-top: 1px dashed rgba(148,163,184,.35);
        color: #9ca3af;
      }
      @media (prefers-reduced-motion: reduce) {
        .btn, .popover { transition: none !important; }
      }
    `;

    const wrap = document.createElement("div");
    wrap.className = "wrap";
    wrap.setAttribute("role", "region");
    wrap.setAttribute("aria-label", "Phishing warning");

    const icon = document.createElement("span");
    icon.className = "icon";
    icon.textContent = "⚠️";

    const text = document.createElement("div");
    text.className = "text";
    text.textContent = "This page may be a phishing site.";

    const btnExplain = document.createElement("button");
    btnExplain.className = "btn";
    btnExplain.type = "button";
    btnExplain.textContent = "Explain";
    btnExplain.setAttribute("aria-expanded", "false");
    btnExplain.setAttribute("aria-controls", "pg-popover");

    // Add to Safe List button
    const btnSafe = document.createElement("button");
    btnSafe.className = "btn btn-safe";
    btnSafe.type = "button";
    btnSafe.textContent = "Add to Safe List";
    btnSafe.setAttribute("aria-label", "Add this site to Safe List");
    btnSafe.addEventListener("click", () => addCurrentToSafeList(btnSafe));

    // Block site button
    const btnBlock = document.createElement("button");
    btnBlock.className = "btn btn-block";
    btnBlock.type = "button";
    btnBlock.textContent = "Block site";
    btnBlock.setAttribute("aria-label", "Block this site");
    btnBlock.addEventListener("click", blockCurrentDomain);

    const score = document.createElement("span");
    score.className = "score";
    score.id = "pg-score";
    score.textContent = "";

    const btnClose = document.createElement("button");
    btnClose.className = "btn-close";
    btnClose.type = "button";
    btnClose.setAttribute("aria-label", "Dismiss warning");
    btnClose.textContent = "✕";

    const popover = document.createElement("div");
    popover.className = "popover";
    popover.id = "pg-popover";
    popover.setAttribute("role", "dialog");
    popover.setAttribute("aria-modal", "false");
    popover.innerHTML = `<div class="title">Why flagged?</div><div class="content">Loading…</div>`;

    const openPopover = () => {
      popover.style.display = "block";
      btnExplain.setAttribute("aria-expanded", "true");
      popover.querySelector(".content").textContent = "Loading…";
      safeSendExplain(location.href, (data) => {
        const content = popover.querySelector(".content");
        if (!data) { content.textContent = "Failed to explain."; return; }

        // Respect server-provided cap (falls back to 3)
        const max = Number.isFinite(Number(data.top_n_used))
          ? Number(data.top_n_used)
          : 3;

        const uf = data.user_friendly || {};
        const items = [];

        if (uf.headline) items.push(`<div class="item"><strong>${uf.headline}</strong></div>`);

        if (Array.isArray(uf.bullets) && uf.bullets.length) {
          uf.bullets.slice(0, max).forEach(b => {
            const lvl = b.level || "low";
            const hint = b.hint ? ` <span style="opacity:.8">— ${b.hint}</span>` : "";
            items.push(`<div class="item ${lvl}">• ${b.text}${hint}</div>`);
          });
        }

        if (Array.isArray(uf.tips) && uf.tips.length) {
          items.push(`<div class="item divider"><em>What to do:</em></div>`);
          uf.tips.slice(0, 3).forEach(t => items.push(`<div class="item">• ${t}</div>`));
        }

        if (!items.length) {
          const tc = (data.top_contributors || []).map(x => `• ${x.feature} (${x.direction})`);
          const rs = (data.reasons || []);
          const lines = (tc.length ? tc : rs).slice(0, max);
          content.innerHTML = lines.map(t => `<div class="item">${t}</div>`).join("");
        } else {
          content.innerHTML = items.join("");
        }
      });
    };

    const closePopover = () => {
      popover.style.display = "none";
      btnExplain.setAttribute("aria-expanded", "false");
    };

    btnExplain.addEventListener("click", () => {
      if (popover.style.display === "block") closePopover();
      else openPopover();
    });

    btnClose.addEventListener("click", () => { removeUI(); });

    root.addEventListener("click", (e) => {
      const path = e.composedPath();
      if (path.includes(btnExplain) || path.includes(popover)) return;
      closePopover();
    });

    on(root, "keydown", (e) => { if (e.key === "Escape") closePopover(); });

    // Order: icon, text, Explain, Safe, Block, score, close
    wrap.appendChild(icon);
    wrap.appendChild(text);
    wrap.appendChild(btnExplain);
    wrap.appendChild(btnSafe);
    wrap.appendChild(btnBlock);
    wrap.appendChild(score);
    wrap.appendChild(btnClose);

    root.appendChild(style);
    root.appendChild(wrap);
    wrap.appendChild(popover);

    // Reserve space so page content isn’t hidden under the fixed bar
    try {
      const addSpace = () => {
        document.documentElement.style.scrollMarginTop = "52px";
        document.body.style.paddingTop = "52px";
      };
      addSpace();
      setTimeout(addSpace, 0);
    } catch {}

    document.body.appendChild(host);
    els = { wrap, score, btnExplain, btnSafe, btnBlock, btnClose, popover };
    return els;
  }

  // Remove UI and restore page spacing
  function removeUI() {
    if (!host) return;
    try {
      host.remove();
      document.body.style.paddingTop = "";
      document.documentElement.style.scrollMarginTop = "";
    } catch {}
    host = root = els = null;
  }

  // ---- Full-page block overlay (SHOW_BLOCK / HIDE_BLOCK) ----
  function createBlockOverlay() {
    if (blockHost) return;
    blockHost = document.createElement("div");
    blockHost.id = "phishguard-block-host";
    blockHost.style.all = "initial";
    blockHost.style.position = "fixed";
    blockHost.style.inset = "0";
    blockHost.style.zIndex = "2147483647";

    const sroot = blockHost.attachShadow({ mode: "open" });
    const style = document.createElement("style");
    style.textContent = `
      :host { all: initial; }
      .blk {
        position:fixed; inset:0;
        display:flex; flex-direction:column; align-items:center; justify-content:center;
        background:#111827; color:#e5e7eb; font-family:system-ui, -apple-system, Segoe UI, Roboto, Arial, sans-serif;
        text-align:center; padding: 0 16px;
      }
      .title { font-size:20px; margin-bottom:8px }
      .desc { font-size:13px; color:#9ca3af; margin-bottom:14px; max-width:520px }
      .row { display:flex; gap:8px; justify-content:center; flex-wrap:wrap; }
      .btn {
        border:1px solid #1f2937; background:#0b1220; color:#e5e7eb;
        border-radius:10px; padding:10px 14px; cursor:pointer; font-size:13px;
      }
      .btn:hover { filter: brightness(1.12); }
      .danger { background:#3f1d1d; border-color:#7b1113; }
      .danger:hover { background:#7b1113; }
    `;
    const wrap = document.createElement("div");
    wrap.className = "blk";
    wrap.innerHTML = `
      <div class="title">Site blocked by PhishGuard</div>
      <div class="desc">You blocked this domain. You can unblock it from the extension popup or options.</div>
      <div class="row">
        <button id="pg-unblock" class="btn">Unblock for now</button>
      </div>
    `;
    sroot.appendChild(style);
    sroot.appendChild(wrap);

    // Stop background scroll
    try { document.documentElement.style.overflow = "hidden"; } catch {}

    // Unblock (session/global) request to background for this domain
    wrap.querySelector("#pg-unblock")?.addEventListener("click", () => {
      // Optimistic UI: hide overlay immediately
      removeBlockOverlay();
      sendRuntimeMessageSafe({ type: "REQUEST_UNBLOCK_DOMAIN", url: location.href });
    });

    document.documentElement.appendChild(blockHost);
  }

  function removeBlockOverlay() {
    if (!blockHost) return;
    try { blockHost.remove(); } catch {}
    try { document.documentElement.style.overflow = ""; } catch {}
    blockHost = null;
  }

  // Unified message bus (content-side handlers)
  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (!msg || !msg.type) { sendResponse?.({ ok: false }); return; }

    if (msg.type === "PING") {
      sendResponse?.({ ok: true, where: "content" });
      return;
    }

    if (msg.type === "SHOW_WARNING") {
      const { data } = msg;
      const ui = createUI();
      const sc = Number(data.score_final ?? data.score ?? 0);  // prefer blended score
      ui.score.textContent = `score: ${sc.toFixed(3)}`;
      sendResponse?.({ ok: true });
      return;
    }

    if (msg.type === "HIDE_WARNING") {
      removeUI();
      sendResponse?.({ ok: true });
      return;
    }

    if (msg.type === "SHOW_BLOCK") {
      // Show full-screen overlay and (optionally) hide banner
      removeUI();
      createBlockOverlay();
      sendResponse?.({ ok: true });
      return;
    }

    if (msg.type === "HIDE_BLOCK") {
      removeBlockOverlay();
      sendResponse?.({ ok: true });
      return;
    }

    if (msg.type === "GET_CONTENT_FEATURES") {
      try {
        const features = window.__PG_FEATURES__ || collectContentFeatures();
        sendResponse?.({ ok: true, features });
      } catch (e) {
        sendResponse?.({ ok: false, error: e?.message || "collect failed" });
      }
      return; // synchronous reply
    }

    sendResponse?.({ ok: false, error: "unknown message" });
  });

  // Cleanup on unload
  on(window, "pagehide", () => { removeUI(); removeBlockOverlay(); }, { once: true });
  on(window, "beforeunload", () => { removeUI(); removeBlockOverlay(); }, { once: true });
})();
