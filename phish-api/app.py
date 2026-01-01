import os, json, time, math, re
from datetime import datetime, timezone
from functools import lru_cache
from urllib.parse import urljoin, urlparse

from flask import Flask, request, jsonify
from dotenv import load_dotenv
import pandas as pd
import joblib
import tldextract
import numpy as np

# SQLite
import sqlite3
from pathlib import Path

# CSV export:
import csv, io
from flask import Response

# =============================================================================
# Configuration
# =============================================================================
load_dotenv(override=True)  # load .env if present

MODEL_PATH   = os.getenv("MODEL_PATH", "lightgbm_phishing_pipeline.joblib")
THRESHOLD    = float(os.getenv("THRESHOLD", "0.45"))
API_KEY      = os.getenv("API_KEY", "123")                 # simple header auth (x-api-key)
WHOIS_ENABLE = os.getenv("WHOIS_ENABLE", "1") == "1"
WHOIS_TIMEOUT= float(os.getenv("WHOIS_TIMEOUT", "0.35"))   # seconds
TOP_N_REASONS= int(os.getenv("TOP_N_REASONS", "3"))

# Content blending / fallback
CONTENT_ALPHA          = float(os.getenv("CONTENT_ALPHA", "0.70"))  # weight on model score
CONTENT_FALLBACK_FETCH = os.getenv("CONTENT_FALLBACK_FETCH", "0") == "1"
CONTENT_FETCH_TIMEOUT  = float(os.getenv("CONTENT_FETCH_TIMEOUT", "1.0"))

# Context-aware adjustments
CONTEXT_TRUST_ENABLE = os.getenv("CONTEXT_TRUST_ENABLE", "1") == "1"
CONTEXT_TRUST_MAX    = float(os.getenv("CONTEXT_TRUST_MAX", "0.15"))   # max amount subtracted from final score
CONTEXT_TRUSTED_BRANDS = [b.strip().lower() for b in os.getenv(
    "CONTEXT_TRUSTED_BRANDS",
    "google,microsoft,apple,amazon,facebook,instagram,github,dropbox"
).split(",") if b.strip()]

# --- Admin auth (admin-only export) ---
# Comma-separated admin keys; default includes 1234 per your note.
ADMIN_API_KEYS = set([k.strip() for k in os.getenv("ADMIN_API_KEYS", "1234").split(",") if k.strip()])

# Feedback storage (SQLite default)
FEEDBACK_STORE = os.getenv("FEEDBACK_STORE", "sqlite")  # 'sqlite' or 'file'
FEEDBACK_DB    = os.getenv("FEEDBACK_DB", "feedback.db")

# Optional libs for server-side content feature fallback
try:
    import requests
    from bs4 import BeautifulSoup
except Exception:
    requests = None
    BeautifulSoup = None

SUSPICIOUS_TOKENS = [
    "login","verify","secure","update","wallet","support",
    "reset","confirm","account","billing","password","gift"
]

# =============================================================================
# Model loading
# =============================================================================
def load_model(path: str):
    """Load a scikit-learn/LightGBM pipeline via joblib with a helpful error."""
    try:
        pipe = joblib.load(path)
        return pipe
    except Exception as e:
        raise RuntimeError(
            f"Failed to load model '{path}'. "
            f"Check Python/NumPy/sklearn/lightgbm versions. Details: {e}"
        )

PIPELINE = load_model(MODEL_PATH)

# SHAP is optional; app must stay healthy without it
try:
    import shap
    SHAP_AVAILABLE = True
except Exception:
    shap = None
    SHAP_AVAILABLE = False

def get_model_parts(pipe):
    """Return (preprocessor, estimator) from a named_steps pipeline, if present."""
    pre = None
    est = None
    try:
        pre = pipe.named_steps.get("pre")
        est = pipe.named_steps.get("est")
    except Exception:
        pass
    return pre, est

def get_transformed_feature_names(pre):
    """
    Names after ColumnTransformer: numeric names + one-hot column names.
    Falls back to generated names when unavailable.
    """
    num_names, cat_names = [], []
    if pre is None:
        return []
    for name, transf, cols in pre.transformers_:
        if name == "remainder":
            continue
        cols = list(cols) if isinstance(cols, (list, tuple, np.ndarray)) else [cols]
        if hasattr(transf, "get_feature_names_out"):
            try:
                cat_names = list(transf.get_feature_names_out(cols))
            except Exception:
                cat_names = [f"{cols[0]}_{i}" for i in range(100)]
        else:
            num_names = cols
    return list(num_names) + list(cat_names)

PRE, EST = get_model_parts(PIPELINE)
TRANSFORMED_FEATURE_NAMES = get_transformed_feature_names(PRE)

# Build TreeExplainer once (binary classifier)
EXPLAINER = None
if SHAP_AVAILABLE and EST is not None:
    try:
        EXPLAINER = shap.TreeExplainer(EST)
    except Exception:
        EXPLAINER = None  # keep server healthy even if SHAP init fails

# =============================================================================
# Schema introspection
# =============================================================================
def infer_schema_from_pipeline(pipe):
    """Best-effort read of expected columns, split into numerics vs categoricals."""
    schema = {"all": [], "numerics": [], "categoricals": []}
    schema["all"] = list(getattr(pipe, "feature_names_in_", []))

    try:
        from sklearn.compose import ColumnTransformer
        ct = None
        for _, step in getattr(pipe, "named_steps", {}).items():
            if isinstance(step, ColumnTransformer):
                ct = step
                break
        if ct is not None:
            for name, transf, cols in ct.transformers_:
                if name == "remainder":
                    continue
                cols = list(cols) if isinstance(cols, (list, tuple)) else [cols]
                tname = transf.__class__.__name__.lower()
                if "onehot" in tname:
                    schema["categoricals"] += cols
                else:
                    schema["numerics"] += cols
    except Exception:
        pass

    schema["numerics"] = list(dict.fromkeys(schema["numerics"]))
    schema["categoricals"] = list(dict.fromkeys(schema["categoricals"]))
    return schema

MODEL_SCHEMA = infer_schema_from_pipeline(PIPELINE)
EXPECTED_COLS = list(getattr(PIPELINE, "feature_names_in_", []))

# =============================================================================
# WHOIS (optional, cached)
# =============================================================================
try:
    import whois  # python-whois
except Exception:
    whois = None

def _safe_days_between(a, b):
    """Return full-day difference between datetimes; -1 on failure."""
    try:
        return int((b - a).total_seconds() // 86400)
    except Exception:
        return -1

@lru_cache(maxsize=20000)
def whois_lookup(domain: str):
    """
    Cached WHOIS lookup → registrar, creation/expiration dates + flags.
    Respects WHOIS_ENABLE and WHOIS_TIMEOUT.
    """
    if not WHOIS_ENABLE or whois is None:
        return {"registrar": None, "creation_date": None, "expiration_date": None, "has_whois": 0, "executed_whois": 0}
    try:
        start = time.time()
        data = whois.whois(domain)
        if time.time() - start > WHOIS_TIMEOUT:
            return {"registrar": None, "creation_date": None, "expiration_date": None, "has_whois": 0, "executed_whois": 1}
        creation = data.creation_date[0] if isinstance(data.creation_date, (list, tuple)) else data.creation_date
        expiry   = data.expiration_date[0] if isinstance(data.expiration_date,(list, tuple)) else data.expiration_date
        registr  = data.registrar
        return {
            "registrar": str(registr) if registr else None,
            "creation_date": creation,
            "expiration_date": expiry,
            "has_whois": 1 if (creation or expiry or registr) else 0,
            "executed_whois": 1
        }
    except Exception:
        return {"registrar": None, "creation_date": None, "expiration_date": None, "has_whois": 0, "executed_whois": 1}

# =============================================================================
# Feature extraction
# =============================================================================
NON_ALNUM = re.compile(r"[^A-Za-z0-9]")

def shannon_entropy(s: str) -> float:
    """Compute Shannon entropy of a string (base-2)."""
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    H = 0.0
    for c in freq.values():
        p = c / n
        H -= p * math.log(p, 2)
    return H

def extract_lexical(url: str):
    """Extract lexical features and host-level stats from the URL string."""
    full = url.strip()
    parts = tldextract.extract(full)  # subdomain, domain, suffix
    host = ".".join([p for p in [parts.subdomain, parts.domain, parts.suffix] if p])
    subdomains = parts.subdomain.split(".") if parts.subdomain else []
    num_subdomains = len([s for s in subdomains if s])

    url_length = len(full)
    special_chars = len(NON_ALNUM.findall(full))
    at_in_url = 1 if "@" in full else 0
    multi_slash = 1 if re.search(r"(?<!:)//", full) else 0
    hex_in_path = 1 if re.search(r"%[0-9a-fA-F]{2}", full) or re.search(r"/[0-9a-fA-F]{10,}", full) else 0

    lower = full.lower()
    phishing_keywords = sum(tok in lower for tok in SUSPICIOUS_TOKENS)

    host_entropy = shannon_entropy(host)
    is_ip_host = 1 if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", host) or ":" in host else 0

    return {
        "url_length": url_length,
        "special_chars": special_chars,
        "num_subdomains": num_subdomains,
        "phishing_keywords": phishing_keywords,
        "at_sign": at_in_url,
        "multi_slashes": multi_slash,
        "hex_in_path": hex_in_path,
        "host_entropy": host_entropy,
        "is_ip_host": is_ip_host,
        "host": host,
        "etld1": f"{parts.domain}.{parts.suffix}" if parts.domain and parts.suffix else host,
        "lower_full": lower,
    }

def extract_features(url: str):
    """Combine lexical + WHOIS-derived features into a single dict."""
    lex = extract_lexical(url)
    now = datetime.now(timezone.utc)

    # WHOIS (optional)
    w = whois_lookup(lex["etld1"])
    creation = w["creation_date"]
    expiry   = w["expiration_date"]
    registrar_raw = w["registrar"] or "Unknown"

    domain_age_days = _safe_days_between(creation, now) if creation else -1
    exp_days_left   = _safe_days_between(now, expiry) if expiry else -1

    has_domain_age = 1 if creation else 0
    has_expiration = 1 if expiry else 0
    has_registrar  = 1 if registrar_raw and registrar_raw not in ("Unknown",) else 0

    registrar_binned = registrar_raw or "Unknown"

    matched_tokens = [tok for tok in SUSPICIOUS_TOKENS if tok in (lex.get("lower_full") or "")]

    feats = {
        "url_length": int(lex["url_length"]),
        "special_chars": int(lex["special_chars"]),
        "num_subdomains": int(lex["num_subdomains"]),
        "phishing_keywords": int(lex["phishing_keywords"]),
        "domain_age_days": int(domain_age_days),
        "exp_days_left": int(exp_days_left),
        "has_domain_age": int(has_domain_age),
        "has_expiration": int(has_expiration),
        "has_registrar": int(has_registrar),
        "registrar_binned": str(registrar_binned),
        "at_sign": int(lex["at_sign"]),
        "multi_slashes": int(lex["multi_slashes"]),
        "hex_in_path": int(lex["hex_in_path"]),
        "host_entropy": float(lex["host_entropy"]),
        "is_ip_host": int(lex["is_ip_host"]),
        "matched_tokens": matched_tokens,
    }
    return feats

# =============================================================================
# Fallback heuristic explanations (no-SHAP)
# =============================================================================
def reasons_from_features(feats: dict, top_n: int = 3):
    """Rank simple heuristic reasons and take top_n."""
    candidates = []
    if feats.get("phishing_keywords", 0) > 0:
        candidates.append(("Contains suspicious keywords", 3))
    if feats.get("url_length", 0) >= 75:
        candidates.append(("Unusually long URL", 2))
    if feats.get("special_chars", 0) >= 30:
        candidates.append(("High number of special characters", 2))
    # Keep compatible with older heuristic ("WHOIS info missing")
    if feats.get("has_domain_age", 0) == 0 and feats.get("has_registrar", 0) == 0:
        candidates.append(("WHOIS info missing", 2))
    if feats.get("domain_age_days", -1) >= 0 and feats["domain_age_days"] < 30:
        candidates.append(("Very new domain", 2))
    if feats.get("exp_days_left", -1) >= 0 and feats["exp_days_left"] < 0:
        candidates.append(("Domain appears expired", 1))
    if feats.get("num_subdomains", 0) >= 3:
        candidates.append(("Many subdomains", 1))
    candidates.sort(key=lambda x: (-x[1], x[0]))
    return [c[0] for c in candidates[:top_n]]

def build_row_for_model(feats: dict):
    """Create a one-row DataFrame matching the model schema (with fallbacks)."""
    cols_all = MODEL_SCHEMA.get("all") or list(feats.keys())
    numerics = set(MODEL_SCHEMA.get("numerics", []))
    categoricals = set(MODEL_SCHEMA.get("categoricals", []))

    row = {}
    for c in cols_all:
        v = feats.get(c, None)
        if c in numerics:
            try:
                v = int(v)
            except Exception:
                try:
                    v = float(v)
                except Exception:
                    v = -1
        elif c in categoricals:
            v = "Other" if (v is None or v == "") else str(v)
        else:
            v = -1 if isinstance(v, (int, float)) else (str(v) if v is not None else "Other")
        row[c] = v
    return pd.DataFrame([row], columns=cols_all)

def explain_row(df_row: pd.DataFrame, top_n: int):
    """Return top SHAP contributors if available; otherwise heuristic reasons."""
    if not (SHAP_AVAILABLE and EXPLAINER and PRE is not None and EST is not None):
        return [{"feature": r, "impact": None, "direction": None} for r in reasons_from_features(df_row.to_dict("records")[0], top_n=top_n)]
    X = PRE.transform(df_row)
    X = X.toarray() if hasattr(X, "toarray") else np.asarray(X)
    shap_vals = EXPLAINER.shap_values(X)
    if isinstance(shap_vals, list):
        shap_vals = shap_vals[1]
    values = shap_vals[0]
    names = TRANSFORMED_FEATURE_NAMES or [f"f{i}" for i in range(len(values))]
    pairs = sorted(zip(names, np.abs(values), values), key=lambda z: -z[1])[:top_n]
    out = []
    for name, mag, signed in pairs:
        out.append({
            "feature": name,
            "impact": float(mag),
            "direction": "pushes ↑ phishing" if signed > 0 else "pushes ↓ phishing",
            "shap_value": float(signed)
        })
    return out

# =============================================================================
# Server-side fallback: collect content features (optional)
# =============================================================================
def _same_host(a:str, b:str) -> bool:
    try:
        return urlparse(a).netloc == urlparse(b).netloc
    except Exception:
        return True

def fallback_fetch_content_features(url: str):
    """If enabled, fetch HTML and compute lightweight content features."""
    if not (CONTENT_FALLBACK_FETCH and requests and BeautifulSoup):
        return {}
    try:
        resp = requests.get(url, timeout=CONTENT_FETCH_TIMEOUT, headers={"User-Agent": "Mozilla/5.0"})
        if not (200 <= resp.status_code < 400):
            return {}
        soup = BeautifulSoup(resp.text, "html.parser")
        origin = f"{urlparse(url).scheme}://{urlparse(url).netloc}"

        hasPwd = bool(soup.select('input[type="password"]'))
        text = (soup.get_text(" ", strip=True) or "").lower()
        hasLoginWords = any(w in text for w in ["login","sign in","password","verify","update"])
        has_login_form = hasPwd or hasLoginWords

        external_forms = False
        for f in soup.find_all("form"):
            action = f.get("action")
            if action:
                absu = urljoin(origin, action)
                if not _same_host(absu, origin):
                    external_forms = True
                    break

        links = [a.get("href") for a in soup.find_all("a") if a.get("href")]
        totalLinks = externalLinks = 0
        for h in links:
            absu = urljoin(origin, h)
            if absu.startswith(("http://","https://")):
                totalLinks += 1
                if not _same_host(absu, origin):
                    externalLinks += 1
        extRatio = (externalLinks/totalLinks) if totalLinks else 0.0
        many_external_links = extRatio > 0.35

        iframe_count = len(soup.find_all("iframe"))
        data_uri_images = len([1 for img in soup.find_all("img") if (img.get("src") or "").startswith("data:")])

        favicon_external = False
        fav = soup.find("link", rel=lambda v: v and "icon" in v)
        if fav and fav.get("href"):
            absu = urljoin(origin, fav.get("href"))
            favicon_external = not _same_host(absu, origin)

        scripts = [(s.get("src") or "") + (s.string or "") for s in soup.find_all("script")]
        obfusPattern = re.compile(r"(eval\(|atob\(|Function\(|fromCharCode\(|unescape\()", re.I)
        longHex = re.compile(r"[A-Fa-f0-9]{80,}")
        script_obfuscation = any(obfusPattern.search(s) or longHex.search(s) for s in scripts)

        host = urlparse(url).netloc.lower()
        brands = ["paypal","apple","google","microsoft","amazon","facebook","instagram","bank","wallet"]
        brand_mentions = [b for b in brands if b in text][:5]
        brand_mismatch = any(b not in host for b in brand_mentions)

        return {
            "has_login_form": has_login_form,
            "external_forms": external_forms,
            "many_external_links": many_external_links,
            "iframe_count": iframe_count,
            "data_uri_images": data_uri_images,
            "favicon_external": favicon_external,
            "script_obfuscation": script_obfuscation,
            "brand_mismatch": brand_mismatch,
            "brand_mentions": brand_mentions,
            "total_links": totalLinks,
            "external_links": externalLinks,
            "external_ratio": round(extRatio, 2),
        }
    except Exception:
        return {}

# =============================================================================
# Content risk aggregation (0..1)
# =============================================================================
def compute_content_risk(cf: dict) -> float:
    """Weighted sum of content features clamped to [0, 1]."""
    if not cf:
        return 0.0
    risk = 0.0
    def add(cond, w):
        nonlocal risk
        if cond:
            risk += w

    add(cf.get("has_login_form"),       0.45)
    add(cf.get("external_forms"),       0.25)
    add(cf.get("brand_mismatch"),       0.25)
    add(cf.get("many_external_links"),  0.15)
    add((cf.get("data_uri_images",0) > 0), 0.10)
    add((cf.get("iframe_count",0) >= 3),   0.10)
    add(cf.get("favicon_external"),     0.10)
    add(cf.get("script_obfuscation"),   0.20)

    return float(max(0.0, min(1.0, risk)))

# =============================================================================
# Context trust (0..1) → scaled by CONTEXT_TRUST_MAX and subtracted
# =============================================================================
def compute_context_trust(url: str, feats: dict, content_feats: dict) -> tuple[float, list]:
    """
    Return (trust_score_0_to_1, reasons_list). The final 'bonus' subtracted from
    final score is CONTEXT_TRUST_MAX * trust_score.
    """
    if not CONTEXT_TRUST_ENABLE:
        return 0.0, []

    reasons = []
    trust = 0.0

    # 1) HTTPS (tiny bonus; HTTPS alone doesn't mean safe)
    try:
        if urlparse(url).scheme.lower() == "https":
            trust += 0.03
            reasons.append("Uses HTTPS")
    except Exception:
        pass

    # 2) Domain age & registrar (older + registrar present → more trust)
    if feats.get("has_domain_age") and feats.get("domain_age_days", -1) >= 365 * 3:
        trust += 0.08
        reasons.append("Domain age ≥ 3 years")

    if feats.get("has_registrar"):
        trust += 0.03
        reasons.append("Registrar info present")

    # 3) Brand mentions on page that match host (no mismatch)
    cf = content_feats or {}
    mentions = [b.lower() for b in (cf.get("brand_mentions") or [])]
    mismatch = bool(cf.get("brand_mismatch"))
    if mentions and not mismatch:
        if any(b in CONTEXT_TRUSTED_BRANDS for b in mentions):
            trust += 0.07
        else:
            trust += 0.04
        reasons.append("Brand matches site domain")

    # 4) No sketchy content signals (forms/scripts/links look fine)
    if not cf.get("external_forms") and not cf.get("script_obfuscation") and not cf.get("many_external_links"):
        trust += 0.04
        reasons.append("Page content looks consistent")

    # 5) Host looks normal (not IP; limited subdomains)
    if feats.get("is_ip_host", 0) == 0 and feats.get("num_subdomains", 0) <= 2:
        trust += 0.02
        reasons.append("Normal host structure")

    # Clamp to [0,1]
    trust = max(0.0, min(1.0, trust))
    return trust, reasons

# =============================================================================
# Friendly explanations (user-facing bullets + tips)
# =============================================================================
def friendly_explanations(
    feats: dict,
    shap_top: list,
    final_score: float,
    threshold: float,
    content_feats: dict = None,
    content_risk: float = 0.0,
    top_n: int = TOP_N_REASONS
):
    """
    Build user-friendly bullets. Caps both SHAP-derived items and the final bullets list to `top_n`.
    """
    bullets = []

    def add(level, text, hint=None):
        item = {"level": level, "text": text}
        if hint: item["hint"] = hint
        bullets.append(item)

    # Plain-language checks from raw features
    if feats.get("phishing_keywords", 0) > 0:
        toks = feats.get("matched_tokens", [])
        if toks:
            add("high", f"The link mentions sign-in words ({', '.join(toks)}) often seen in scams.",
                "Be careful with pages asking you to “verify” or “reset”.")
        else:
            add("high", "The link contains words commonly used in scams (like login/verify).")

    if feats.get("url_length", 0) >= 120:
        add("high", "The address is extremely long, which can hide tricks.")
    elif feats.get("url_length", 0) >= 75:
        add("medium", "The address is unusually long.")

    if feats.get("special_chars", 0) >= 30:
        add("medium", "The address has many special symbols, which is unusual.")

    if feats.get("num_subdomains", 0) >= 4:
        add("medium", "The address has many dots/subdomains.")
    elif feats.get("num_subdomains", 0) == 3:
        add("low", "The address uses several subdomains (might be fine, but be cautious).")

    if feats.get("has_domain_age", 0) == 0:
        add("medium", "We couldn’t confirm when this site’s domain was created.")
    elif feats.get("domain_age_days", -1) >= 0 and feats["domain_age_days"] < 30:
        add("high", "This website’s domain looks very new.")

    if feats.get("exp_days_left", -1) < 0:
        add("medium", "This domain may be expired.")

    if feats.get("is_ip_host", 0) == 1:
        add("high", "The address uses a raw IP instead of a site name (often risky).")

    if feats.get("at_sign", 0) == 1:
        add("medium", "The address contains an ‘@’ which can hide the real destination.")

    if feats.get("multi_slashes", 0) == 1:
        add("low", "The address has extra ‘//’ parts, which looks odd.")

    if feats.get("hex_in_path", 0) == 1:
        add("low", "The link path looks obfuscated.")

    if feats.get("host_entropy", 0) > 3.8:
        add("medium", "The site name looks random (hard to read or remember).")

    # Content-based bullets
    cf = content_feats or {}
    if cf.get("has_login_form"):      add("high", "This page asks for a password or sign-in.", "Never enter codes on suspicious pages.")
    if cf.get("external_forms"):      add("high", "The sign-in form sends data to another site.", "This is a common phishing trick.")
    if cf.get("brand_mismatch"):      add("high", "The page mentions a brand that doesn’t match the site address.")
    if cf.get("many_external_links"): add("medium", "Unusual number of links go to other sites.")
    if cf.get("script_obfuscation"):  add("medium", "The page uses obfuscated scripts.", "Legitimate sites rarely need this.")
    if cf.get("favicon_external"):    add("low", "Favicon is loaded from a different site.")
    if (cf.get("iframe_count",0) >= 3): add("low", "Page uses many iframes.")
    if (cf.get("data_uri_images",0) > 0): add("low", "Page uses embedded images (data URIs).")

    # SHAP contributors → add top positive contributors as high-level bullets
    def prettify_shap_name(name):
        if name.startswith("registrar_binned_"):
            return "Registrar: " + name.replace("registrar_binned_", "").replace("_", " ").strip().strip(".")
        mapping = {
            "url_length": "Long address",
            "special_chars": "Many special symbols",
            "num_subdomains": "Many subdomains",
            "phishing_keywords": "Suspicious words",
            "domain_age_days": "Very new domain",
            "exp_days_left": "Domain expiry issue",
            "has_domain_age": "Missing domain history",
            "has_expiration": "Missing expiry info",
            "has_registrar": "Registrar info missing",
            "is_ip_host": "Uses an IP instead of a name",
            "at_sign": "Contains @ in address",
            "multi_slashes": "Odd slashes in address",
            "hex_in_path": "Obfuscated path",
            "host_entropy": "Random-looking site name",
        }
        for k, v in mapping.items():
            if k in name:
                return v
        return name

    added = 0
    for c in (shap_top or []):
        if added >= max(0, int(top_n)):
            break
        text = prettify_shap_name(str(c.get("feature","")))
        if text and "↑" in (c.get("direction","")):
            bullets.append({"level": "high", "text": text})
            added += 1

    # Overall headline from final score
    risk = "high" if final_score >= max(threshold, 0.7) else ("medium" if final_score >= threshold else "low")
    headline = "This page looks risky." if risk in ("high","medium") else "This page looks safe."
    tips = (
        ["Do not enter passwords or codes.",
         "Check the address bar (domain spelling) carefully.",
         "When in doubt, close this tab and go to the site from your own bookmark."]
        if risk in ("high","medium")
        else ["No issues spotted. Still be cautious with unexpected requests."]
    )

    # Deduplicate then cap
    seen, friendly_bullets = set(), []
    for b in bullets:
        key = (b["level"], b["text"])
        if key not in seen:
            seen.add(key)
            friendly_bullets.append(b)

    cap = max(1, int(top_n))
    return {
        "headline": headline,
        "risk": risk,
        "bullets": friendly_bullets[:cap],
        "tips": tips
    }

# =============================================================================
# Auth helpers (user vs admin)
# =============================================================================
def _header_key(req):
    return (req.headers.get("x-api-key") or "").strip()

def has_valid_user_key(req):
    # allow normal user key OR any admin key
    k = _header_key(req)
    if not API_KEY and not ADMIN_API_KEYS:
        return True
    return (k == API_KEY) or (k in ADMIN_API_KEYS)

def is_admin(req):
    k = _header_key(req)
    return bool(k and (k in ADMIN_API_KEYS))

# =============================================================================
# Feedback persistence (SQLite / file)
# =============================================================================
def _ensure_db():
    con = sqlite3.connect(FEEDBACK_DB)
    con.execute("""
      CREATE TABLE IF NOT EXISTS feedback (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts INTEGER NOT NULL,
        url TEXT NOT NULL,
        user_label INTEGER NOT NULL CHECK(user_label IN (0,1)),
        score_model REAL,
        score_content REAL,
        score_final REAL,
        label_final INTEGER,
        notes TEXT
      );
    """)
    # Try to add 'action' column if it doesn't exist
    try:
        con.execute("ALTER TABLE feedback ADD COLUMN action TEXT;")
    except Exception:
        pass
    con.commit(); con.close()

if FEEDBACK_STORE == "sqlite":
    _ensure_db()

def save_feedback_sqlite(entry: dict):
    con = sqlite3.connect(FEEDBACK_DB)
    con.execute(
        "INSERT INTO feedback(ts,url,user_label,score_model,score_content,score_final,label_final,notes,action) "
        "VALUES(?,?,?,?,?,?,?,?,?)",
        (
            entry["ts"], entry["url"], entry["user_label"],
            entry.get("score_model"), entry.get("score_content"),
            entry.get("score_final"), entry.get("label_final"),
            entry.get("notes"), entry.get("action")
        )
    )
    con.commit(); con.close()

# =============================================================================
# Flask application
# =============================================================================
app = Flask(__name__)

@app.get("/debug/schema")
def debug_schema():
    return jsonify(MODEL_SCHEMA)

@app.get("/healthz")
def health():
    """Health endpoint exposing model + config basics."""
    return jsonify({"status": "ok", "model_loaded": True, "threshold": THRESHOLD, "content_alpha": CONTENT_ALPHA})

# -------- NEW: whoami (so the Options page can decide to show Export row) ---
@app.get("/whoami")
def whoami():
    if is_admin(request):
        return jsonify({"role": "admin"})
    elif has_valid_user_key(request):
        return jsonify({"role": "user"})
    return jsonify({"role": "anon"}), 401

# ------------------------- /score (analysis mode + context trust) -------------------------
@app.post("/score")
def score():
    if not has_valid_user_key(request):
        return jsonify({"error": "unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()
    content_feats = data.get("content_features") or {}
    top_n = int(data.get("top_n", TOP_N_REASONS))
    mode = (data.get("analysis_mode") or "both").lower()
    action = (data.get("action") or "auto_scan").lower()  # track button pressed / trigger
    if not url:
        return jsonify({"error": "missing 'url'"}), 400

    # Optional: server-side content features if client didn't send any
    if not content_feats:
        content_feats = fallback_fetch_content_features(url)

    t0 = time.time()

    # 1) Build raw features & model prediction
    feats = extract_features(url)
    df = build_row_for_model(feats)
    proba = float(PIPELINE.predict_proba(df)[0, 1])  # model-side probability

    # 2) Content risk
    c_risk = compute_content_risk(content_feats)

    # 3) Choose pre-context final score by analysis mode
    if mode == "url":
        final_pre = proba
    elif mode == "content":
        final_pre = c_risk
    else:
        final_pre = CONTENT_ALPHA * proba + (1.0 - CONTENT_ALPHA) * c_risk  # both

    # 4) Context trust bonus → subtract from chosen final
    ctx_trust, ctx_reasons = compute_context_trust(url, feats, content_feats)
    context_bonus = CONTEXT_TRUST_MAX * ctx_trust
    final_adj = max(0.0, min(1.0, final_pre - context_bonus))

    label_final = int(final_adj >= THRESHOLD)

    # 5) User-friendly explanations from adjusted final score (honor top_n)
    friendly = friendly_explanations(
        feats, [], final_adj, THRESHOLD, content_feats, c_risk, top_n=top_n
    )

    # 6) Split renderer payloads
    ui_bullets = friendly                      # headline/risk/bullets/tips
    ui_shap = None                             # only provided in /explain

    return jsonify({
        "url": url,
        "threshold": THRESHOLD,
        "content_alpha": CONTENT_ALPHA,
        "analysis_mode_used": mode,
        "action_used": action,                 # <-- track trigger
        "score": proba,                        # legacy (model-only)
        "label": int(proba >= THRESHOLD),      # legacy (model-only)
        "score_model": proba,
        "score_content": c_risk,
        "score_final_before_context": final_pre,   # pre-context according to mode
        "context_trust": ctx_trust,
        "context_bonus": context_bonus,
        "score_final": final_adj,                  # adjusted final
        "label_final": label_final,
        "context_reasons": ctx_reasons,
        "used_content_features": bool(content_feats),

        # split renderers
        "ui_bullets": ui_bullets,
        "ui_shap": ui_shap,

        # backward-compat
        "user_friendly": friendly,
        "top_n_used": top_n,

        "latency_ms": int((time.time() - t0) * 1000)
    })

# -------------------- /explain (analysis mode + SHAP + context trust) ---------------------
@app.post("/explain")
def explain():
    if not has_valid_user_key(request):
        return jsonify({"error": "unauthorized"}), 401
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()
    top_n = int(data.get("top_n", TOP_N_REASONS))
    content_feats = data.get("content_features") or {}
    mode = (data.get("analysis_mode") or "both").lower()
    action = (data.get("action") or "explain").lower()  # track trigger
    if not url:
        return jsonify({"error": "missing 'url'"}), 400

    if not content_feats:
        content_feats = fallback_fetch_content_features(url)

    t0 = time.time()

    feats = extract_features(url)
    df_row = build_row_for_model(feats)

    # Model probability
    proba = float(PIPELINE.predict_proba(df_row)[0, 1])

    # Content risk
    c_risk = compute_content_risk(content_feats)

    # Choose pre-context final by analysis mode
    if mode == "url":
        final_pre = proba
    elif mode == "content":
        final_pre = c_risk
    else:
        final_pre = CONTENT_ALPHA * proba + (1.0 - CONTENT_ALPHA) * c_risk

    # Context trust
    ctx_trust, ctx_reasons = compute_context_trust(url, feats, content_feats)
    context_bonus = CONTEXT_TRUST_MAX * ctx_trust
    final_adj = max(0.0, min(1.0, final_pre - context_bonus))

    label_final = int(final_adj >= THRESHOLD)

    # SHAP contributors (model side) honoring top_n
    top_contribs = explain_row(df_row, top_n=top_n)

    # Split renderer payloads
    ui_bullets = friendly_explanations(
        feats, top_contribs, final_adj, THRESHOLD, content_feats, c_risk, top_n=top_n
    )
    ui_shap = { "top_contributors": top_contribs }

    return jsonify({
        "url": url,
        "threshold": THRESHOLD,
        "content_alpha": CONTENT_ALPHA,
        "analysis_mode_used": mode,
        "action_used": action,                     # <-- track trigger

        "score": proba,                            # legacy
        "label": int(proba >= THRESHOLD),          # legacy
        "score_model": proba,
        "score_content": c_risk,
        "score_final_before_context": final_pre,
        "context_trust": ctx_trust,
        "context_bonus": context_bonus,
        "score_final": final_adj,
        "label_final": label_final,

        # split renderers
        "ui_bullets": ui_bullets,
        "ui_shap": ui_shap,

        # backward-compat
        "top_contributors": top_contribs,
        "user_friendly": ui_bullets,
        "used_content_features": bool(content_feats),
        "context_reasons": ctx_reasons,
        "top_n_used": top_n,

        "latency_ms": int((time.time() - t0) * 1000)
    })

# ----------------------- /feedback (SQLite or file) -----------------------
@app.post("/feedback")
def feedback():
    if not has_valid_user_key(request):
        return jsonify({"error": "unauthorized"}), 401

    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()
    if not url:
        return jsonify({"error": "missing 'url'"}), 400

    label = data.get("user_label")
    if str(label) not in ("0", "1"):
        return jsonify({"error": "missing 'user_label' (0 or 1)"}), 400
    label = int(label)

    entry = {
        "ts": int(time.time()),
        "url": url,
        "user_label": label,
        "score_model": data.get("score_model", data.get("score")),
        "score_content": data.get("score_content"),
        "score_final": data.get("score_final"),
        "label_final": data.get("label_final"),
        "notes": data.get("notes"),
        "action": (data.get("action") or data.get("action_used") or "").lower() or None
    }

    if FEEDBACK_STORE == "sqlite":
        save_feedback_sqlite(entry)
    else:
        # JSONL fallback
        with open("feedback_log.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    return jsonify({"ok": True})

# ------------------------ /feedback/export.csv (ADMIN ONLY) ----------------------------
@app.get("/feedback/export.csv")
def export_feedback_csv():
    """
    Stream feedback as CSV.
    Optional filters:
      ?from=YYYY-MM-DD&to=YYYY-MM-DD&limit=1000
    ADMIN ONLY.
    """
    if not is_admin(request):
        return jsonify({"error": "forbidden"}), 403

    # Parse optional filters
    q_from = (request.args.get("from") or "").strip()
    q_to   = (request.args.get("to") or "").strip()
    try:
        limit = int(request.args.get("limit", "0"))
        if limit < 0: limit = 0
    except Exception:
        limit = 0

    where = []
    params = []

    # Convert date → unix timestamp at boundaries
    def to_ts(d, end=False):
        try:
            from datetime import datetime
            dt = datetime.strptime(d, "%Y-%m-%d")
            if end:
                dt = dt.replace(hour=23, minute=59, second=59)
            return int(dt.timestamp())
        except Exception:
            return None

    if q_from:
        ts_from = to_ts(q_from, end=False)
        if ts_from is not None:
            where.append("ts >= ?")
            params.append(ts_from)
    if q_to:
        ts_to = to_ts(q_to, end=True)
        if ts_to is not None:
            where.append("ts <= ?")
            params.append(ts_to)

    sql = """
      SELECT
        id,
        ts,
        datetime(ts, 'unixepoch', 'localtime') AS ts_local,
        url,
        user_label,
        score_model,
        score_content,
        score_final,
        label_final,
        notes,
        action
      FROM feedback
    """
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY id DESC"
    if limit:
        sql += f" LIMIT {int(limit)}"

    con = sqlite3.connect(FEEDBACK_DB)
    cur = con.cursor()
    rows = cur.execute(sql, params)

    # Stream CSV content
    def generate():
        output = io.StringIO()
        writer = csv.writer(output)
        header = [
            "id", "ts", "ts_local", "url", "user_label",
            "score_model", "score_content", "score_final",
            "label_final", "notes", "action"
        ]
        writer.writerow(header)
        yield output.getvalue()
        output.seek(0); output.truncate(0)

        for r in rows:
            writer.writerow(r)
            yield output.getvalue()
            output.seek(0); output.truncate(0)

        con.close()

    from datetime import datetime as _dt
    fname = f"feedback_{_dt.now().strftime('%Y%m%d_%H%M%S')}.csv"
    return Response(
        generate(),
        mimetype="text/csv",
        headers={
            "Content-Disposition": f'attachment; filename="{fname}"',
            # helps extension JS read the filename header across CORS
            "Access-Control-Expose-Headers": "Content-Disposition"
        }
    )

# =============================================================================
# Entry point
# =============================================================================
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "8000")), debug=True)
