# ZeroRisk

**ZeroRisk** is a full-stack explainable phishing, UPI scam, and malicious link/QR detection platform featuring a React web portal, a FastAPI backend, a **3-Layer Confidence-Gated Detection Architecture**, cached WHOIS and Certificate Transparency enrichment, active scam wave clustering, and a Chrome Manifest V3 browser extension.

Repository: [https://github.com/chaitanya-9889/zerorisk](https://github.com/chaitanya-9889/zerorisk)

---

## 3-Layer Confidence-Gated Architecture

- **Layer 1 — Explainable Local ML, PSL Normalization & Domain-Age Calibration (`ml/` + `backend/app/services/`):**
  - **URL & Text Classifiers:** Lightweight XGBoost URL lexical classifier (`url_model.joblib` with TreeSHAP feature contributions) + TF-IDF & structural-intent Logistic Regression text classifier (`text_model.joblib`).
  - **Public Suffix & URL Intelligence (`ml/features.py`, `url_intel.py`):** Mozilla Public Suffix List (`publicsuffixlist`) accurately resolves global multi-part TLDs (`.ac.in`, `.edu.in`, `.gov.uk`, `.ac.uk`, `.edu.au`, `.edu.sg`) and isolates hostname phishing keywords from benign path segments (`/login`, `/courses`). Probes schemeless URLs over `https://` first (falling back to `http://` only on connection/TLS error), trusts clean same-domain `http -> https` upgrades, enforces a per-hop private-IP SSRF guard on HEAD-only redirect tracing (max 5 hops), and decodes Punycode/homograph and brand-lookalike spoofing.
  - **7-Day Cached WHOIS Calibration (`whois_service.py`, `reports.py`):** 3-second timeout with graceful fallback (`"WHOIS Unavailable / Privacy Protected"`), plus deterministic calibration (`domain_age_established`, `newly_registered_domain`, `whois_unavailable_suspicious_tld`) keeping mature portals safe without shielding lookalikes or threat-feed hits.

- **Layer 2 — Multimodal Semantic & Contradiction Verifier (`backend/app/services/ai_verifier.py` + `qr_decoder.py`):**
  - **Bidirectional Escalation:** Google Gemini REST API inspects SMS/email intent, ambiguous URLs (`25–75`), **high-score clean-domain contradictions** (`raw_layer1 > 75` with `>= 365d` clean HTTPS infrastructure), and **low-score suspicion triggers** (`raw_layer1 < 25` with disposable TLDs, `< 90d` registration, cross-domain redirects, or rotating digit-mirror domains) with strict timeouts (`6s` text / `10s` image) and silent Layer 1 fallback.
  - **Screenshot & QR Scanner (`POST /reports/submit-image`):** Deterministic local `zxing-cpp` + Pillow decoding (`qr_decoder.py`) extracts UPI URIs (`upi://pay?...`) and links before Gemini Vision evaluates fake receipts, credential lures, and receive-money QR traps (storing only concise text summaries in Neon, never raw image bytes).

- **Layer 3 — Cloud Threat Feeds, CT Fallback & Browser DOM Audit (`backend/app/services/threat_intel.py` + `extension/`):**
  - **Zero-Auth Public Threat Feeds:** Lazily caches `openphish.com` and `phishunt.io` plain-text phishing lists in memory (6h TTL, 2.5s timeout, 10k-line cap/feed, outage backoff) to elevate confirmed feed matches to `>= 90` High Risk (`threat_feed_match`).
  - **Certificate Transparency (`crt.sh`) Fallback:** Gated lookup triggered when WHOIS is unavailable/redacted or domain age is missing on borderline scores (24h LRU cache capped at 500 entries, 2.5s timeout), flagging fresh TLS certs (`<= 14 days`, `ct_new_certificate`) and surfacing established history (`>= 365 days`).
  - **Rotating-Mirror Detector:** Identifies short digit-bearing disposable mirror domains (e.g., `net11`, `stream24`, `hdhub4u`, `movies123`) paired with young/unverified registration (`rotating_mirror_pattern`).
  - **Chrome Manifest V3 Shield (`extension/`):** Stateless `Scan Active Tab` (`POST /reports/quick-scan`) runs a read-only **Live DOM Security Audit** (`cross_domain_password_form`, `hidden_prompt_injection`, `suspicious_hidden_iframes`, `context_menu_or_paste_blocked`), paired with right-click Shadow DOM inspection (`background.js`, `content_overlay.js`), one-click threat reporting, and on-demand **Visual Brand Check (Gemini Vision)**.

---

## Security & Privacy Hardening

- **Prompt-Injection Defense & Monotonic Layer 2 Scoring:** Wraps all untrusted text/URL/QR/context inputs in `<untrusted_input>...</untrusted_input>` delimiters, applies a deterministic `+25` `hidden_prompt_injection` penalty on override directives, and enforces strict monotonic scoring (`max(layer1_score, gemini_score)` — Gemini can raise risk but never downgrade Layer 1 on its own).
- **Privacy, PII Masking & EXIF Stripping:** Deterministically masks OTPs (including pre-keyword & action-verb forms), phones, bank accounts, UPI VPAs, emails, PAN, Aadhaar, and URL query/fragment PII (`pii_masker.py`) before Gemini, Neon storage, and the defanged public `/feed` (preserving wave clustering via keyed HMAC-SHA256 `pii_upi_hash` / `pii_contact_hash` prefixes). Strips EXIF/GPS metadata server-side via Pillow re-encoding and provides an HTML5 `<canvas>` **Redact PII** blackout tool on Image/QR uploads before bytes leave the browser.
- **Abuse Prevention & Anti-Wave Poisoning:** Locks `POST /auth/register` to `User` (`403` on self-assigned `Analyst`/`Admin`), adds Admin-only `PATCH /admin/users/{user_id}/role`, enforces isolated sliding-window rate limits (`10/60s` per IP on login & register, `20/60s` per user on scans), validates PNG/JPEG/WEBP magic bytes + `16 MP` decompression-bomb cap, and deduplicates wave counts by unique `user_id`.
- **Fail-Closed Verification & Secret Startup Guard:** Enforces strong `JWT_SECRET_KEY` at FastAPI startup (no production fallback secret; optional `PII_HASH_SECRET` for HMAC hashing). Tracks `verification_status` (`complete` | `partial` | `degraded`) and exact `failed_checks` (`whois`, `threat_feeds`, `crt_sh`, `gemini`, `url_intel`) so low scores with incomplete checks render an amber **Incomplete Check** warning in both the web portal and Chrome extension instead of green **Low Risk**.
- **IP-Pinned SSRF Guard & HTML/JS Redirect Unwrapper:** Resolves DNS once per hop, blocks private/loopback/IPv4-mapped (`::ffff:127.0.0.1`)/CGNAT (`100.64.0.0/10`) IPs, pins `httpx` to the validated IP with `Host` + TLS `sni_hostname`, falls back from `HEAD` (`400/403/405/501` or `200 text/html`) to a `<= 32 KB` streaming `GET`, and unwraps `<meta http-equiv="refresh">` and JS redirects.
- **Extension & Web Portal Hardening:** Restricts CORS to exact `ALLOWED_EXTENSION_IDS` (no wildcard `chrome-extension://*` regex), stores JWTs strictly in `chrome.storage.session` (`TRUSTED_CONTEXTS`), defaults JWT expiry to `12 h`, and serves CSP + `nosniff` + `DENY` framing headers via [frontend/vercel.json](frontend/vercel.json).

---

## Leak-Free ML Accuracy & Latency Summary

Measured directly from [ml/eval_results.json](ml/eval_results.json) (generated `2026-12-22T13:16:27Z`; see [docs/testing-qa.md](docs/testing-qa.md) for full 95% Wilson CIs, URL-shape bias diagnostics, and the `50.1%` CSV template-leak audit):

### Headline Generalization Results (Full-Sample, Leak-Free)

- **Live Temporal URLs (`N = 189`, Feeds OFF — Stage B: Layer 1 + Offline Spoofing):** **80.49% recall (80.5%) and 0.00% FPR** (100.00% precision, 89.19% F1, `0.9780` ROC-AUC). Stage C (Live Redirects & WHOIS/`crt.sh`, Feeds OFF) measured **79.27% recall and 0.00% FPR** (88.44% F1, `0.9399` ROC-AUC), as dead or redacted phishing domains limited live-lookup gains on this snapshot.
- **Unseen-Domain URL Split (`N = 5,713`, 3-way PhiUSIIL, `0` shared domains):** **97.81% precision, 88.42% recall, 1.81% FPR** (92.88% F1, `0.9771` ROC-AUC) at `thr=50` (`96.88%` prec / `88.79%` rec / `2.61%` FPR at validation-frozen `val_opt=45`).
- **Untouched Text Generalization (`N = 4,366`, Template-Grouped CSV, `0` shared normalized templates):** **83.59% recall, 91.06% F1, 0.00% FPR** (100.00% precision, `1.0000` ROC-AUC) — primary untouched text benchmark.

| Benchmark | Samples | Precision | Recall | F1 | FPR | ROC-AUC |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **PhiUSIIL URL (3-way, `0` shared domains, `thr=50`)** | `5,713` | `97.81%` | `88.42%` | `92.88%` | `1.81%` | `0.9771` |
| **PhiUSIIL URL (validation-frozen `val_opt=45`)** | `5,713` | `96.88%` | `88.79%` | `92.66%` | `2.61%` | `0.9771` |
| **Temporal URL — Stage A (ML alone, Feeds OFF)** | `189` | `100.00%` | `73.17%` | `84.51%` | `0.00%` | `0.9731` |
| **Temporal URL — Stage B (+ offline spoofing, Feeds OFF)** | `189` | `100.00%` | `80.49%` | `89.19%` | `0.00%` | `0.9780` |
| **Temporal URL — Stage C (+ live redirects & WHOIS/`crt.sh`, Feeds OFF)** | `189` | `100.00%` | `79.27%` | `88.44%` | `0.00%` | `0.9399` |
| **Temporal URL — Stage D (Feeds OFF + Gemini, exploratory subsample)** | `40` | `100.00%` `[83.18%, 100.00%]` | `95.00%` `[76.39%, 99.11%]` | `97.44%` | `0.00%` `[0.00%, 16.11%]` | `0.9775` |
| **Temporal URL — Stage E (Feeds ON — source-overlap caveat\*)** | `189` | `100.00%` | `100.00%` | `100.00%` | `0.00%` | `1.0000` |
| **SMS/Email CSV (template-grouped, `0` shared templates)** | `4,366` | `100.00%` | `83.59%` | `91.06%` | `0.00%` | `1.0000` |
| **Indian/Hinglish Suite (tuned validation / regression suite)** | `240` | `99.17%` | `100.00%` | `99.59%` | `0.83%` | `1.0000` |

\* *Temporal phishing URLs originate from OpenPhish/Phishunt. **Stages B/C/D (Feeds OFF)** are the leak-free generalization figures; **Stage E (Feeds ON)** is a circular feed-integration sanity check.*

- **Evaluation Rigor & Caveats:**
  - **Stage D (`95.00%` recall, `19/20` phishing, `0.00%` FPR)** is an **exploratory subsample (`N = 40`, 20 phishing / 20 benign)** with wide 95% Wilson CIs (recall `[76.39%, 99.11%]`, precision `[83.18%, 100.00%]`, FPR `[0.00%, 16.11%]`). It is not a full-sample headline metric; `ml/eval_ablation_cache.json` is gitignored (`gemini_cache_hits=40` in the saved JSON — pass `--refresh-stage-c` for fresh live Gemini calls).
  - **Stage E (`100.00%` recall, `N = 189`)** has direct OpenPhish/Phishunt source overlap and verifies feed-matching integration rather than unseen-threat generalization.
  - **240-message Indian/Hinglish suite (`99.59%` F1, `100.00%` recall, `0.83%` FPR)** is a **tuned validation / regression suite** — error analysis on this set guided training rules and examples, so it is not an untouched blind test set. A separate untouched blind Indian/Hinglish holdout set is tracked as the next ML evaluation step.
  - **19 benign hostnames** in `ml/eval_benign_urls.json` also appear in app/ML brand/trusted domain lists; `ml/evaluate.py` logs this overlap and reports a strict zero-code-overlap temporal subset when rerun locally.

- **Latency (Strictly Separated):**
  - **Layer 1 Model-Only Inference Latency (ms):** URL XGBoost `0.572 ms` p50 (`0.835 ms` p95); `predict_url` + TreeSHAP (Stage A) `5.287 ms` p50 (`6.675 ms` p95); Stage B `6.126 ms` p50 (`9.011 ms` p95); `predict_text` `3.514 ms` p50 (`6.779 ms` p95) on CSV and `6.986 ms` p50 (`9.238 ms` p95) on Indian/Hinglish.
  - **Warm End-to-End FastAPI Latency (`NFR-01`):** `1.39s–2.28s` across `/submit`, `/quick-scan`, `/feed`, and `/admin/analytics` with Neon PostgreSQL (all under the `3.0s` SLA).

---

## Core Platform Capabilities

- **Frontend (`frontend/`):** React, Vite, Tailwind CSS (`@tailwindcss/vite`), React Router, Axios, Lucide React, and Recharts.
- **Database:** Serverless PostgreSQL on Neon (`users`, `reports`, `risk_features`, `whois_data`, `review_logs`).
- **5-State Analyst Lifecycle & RBAC:** `Submitted -> Auto-scored -> Under Review -> Confirmed | False Positive` with JWT RBAC (`User`, `Analyst`, `Admin`), audit notes, Analyst Review Queue (`/analyst`), public searchable Community Threat Feed (`/feed`), Admin Analytics Dashboard (`/admin`), and pure-Python Active Scam Wave Clustering (`clustering.py`).
- **Documentation (`docs/`):** See [docs/README.md](docs/README.md) for system design, OO & deployment Mermaid diagrams, SCM/SQA traceability, and BACSE204 QA complexity/testing reports.

---

## Quick Local Run (Windows PowerShell)

```powershell
# 1. Backend (FastAPI — either from repo root or inside backend/)
.\backend\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --reload
# Alternative:
# cd backend
# .venv\Scripts\Activate.ps1
# uvicorn app.main:app --reload

# 2. Frontend (Vite Dev Server on http://localhost:5173)
npm --prefix frontend run dev

# 3. Offline QA & Integration Tests (creates and cleans up isolated test rows)
backend\.venv\Scripts\python.exe -m pytest backend\tests -v

# 4. Optional Selenium 4 E2E Suite (with FastAPI :8000 and Vite :5173 running)
$env:RUN_E2E="1"
backend\.venv\Scripts\python.exe -m pytest backend\tests\test_e2e_selenium.py -v
```

---

## Chrome Manifest V3 Extension

Load `./extension` via `chrome://extensions` → **Developer mode** → **Load unpacked** (zero build step, zero local ML). See [extension/README.md](extension/README.md) for setup details.

- **Scan Active Tab:** Stateless `POST /reports/quick-scan` combined with the read-only **Live DOM Security Audit**.
- **Right-Click "Scan with ZeroRisk" Shield:** Inspect hyperlinks or highlighted messages on WhatsApp Web / Gmail inside a Shadow DOM overlay (`background.js`, `content_overlay.js`).
- **Visual Brand Check (Gemini Vision):** On-demand `chrome.tabs.captureVisibleTab` capture submitted to `POST /reports/submit-image` to detect visual brand spoofing.
- **One-Click Threat Reporting:** Persists confirmed user-reported threats via `POST /reports/submit` for Analyst Review Queue triage.

---

## Production Deployment (Free Tier: Render + Vercel + Neon)

1. **Neon PostgreSQL (Database):**
   - Create a free-tier PostgreSQL project on Neon and copy its SSL connection string (`DATABASE_URL`). Schema tables auto-initialize on FastAPI lifespan startup via `init_db()`.
2. **Render Web Service (FastAPI Backend — 512 MB RAM Free Tier):**
   - Deploy directly from the repository root using [render.yaml](render.yaml):
     - **Build Command:** `pip install -r backend/requirements.txt` (kept free of test-only `pytest`/`selenium` packages from [backend/requirements-dev.txt](backend/requirements-dev.txt)).
     - **Start Command:** `uvicorn app.main:app --app-dir backend --host 0.0.0.0 --port $PORT`
     - **Health Check:** `/health`
     - **Required Environment Variables:** `DATABASE_URL`, `JWT_SECRET_KEY`, `GEMINI_API_KEY`, `GEMINI_MODEL`, and `CORS_ORIGINS` (set to your Vercel URL, e.g. `https://zerorisk.vercel.app`).
3. **Vercel Hobby (React + Vite Frontend):**
   - Set **Root Directory** to `frontend`.
   - [frontend/vercel.json](frontend/vercel.json) configures SPA rewrites (`/(.*) -> /index.html`) for client-side routes (`/scan`, `/my-reports`, `/feed`, `/analyst`, `/admin`).
   - Set `VITE_API_BASE_URL` in Vercel environment variables to your live Render service URL (`https://zerorisk-api.onrender.com`, trailing slashes stripped automatically in [frontend/src/api/client.js](frontend/src/api/client.js)).
4. **Chrome Manifest V3 Extension:**
   - Open extension popup **⚙ Server Settings**, point **FastAPI Backend URL** and **Web Portal URL** to your Render and Vercel URLs, and save (add your unpacked extension ID to `ALLOWED_EXTENSION_IDS` in backend env vars so CORS preflights succeed).
