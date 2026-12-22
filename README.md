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
- **Privacy, PII Masking & EXIF Stripping:** Deterministically masks OTPs, phones, bank accounts, UPI VPAs, emails, PAN, and Aadhaar (`pii_masker.py`) before Gemini, Neon storage, and the defanged public `/feed` (preserving wave clustering via non-reversible SHA-256 `pii_upi_hash` / `pii_contact_hash` prefixes). Strips EXIF/GPS metadata server-side via Pillow re-encoding and provides an HTML5 `<canvas>` **Redact PII** blackout tool on Image/QR uploads before bytes leave the browser.
- **Abuse Prevention & Anti-Wave Poisoning:** Locks `POST /auth/register` to `User` (`403` on self-assigned `Analyst`/`Admin`), adds Admin-only `PATCH /admin/users/{user_id}/role`, enforces isolated sliding-window rate limits (`10/60s` per IP on login & register, `20/60s` per user on scans), validates PNG/JPEG/WEBP magic bytes + `16 MP` decompression-bomb cap, and deduplicates wave counts by unique `user_id`.
- **Fail-Closed Verification UX:** Tracks `verification_status` (`complete` | `partial` | `degraded`) and exact `failed_checks` (`whois`, `threat_feeds`, `crt_sh`, `gemini`, `url_intel`) so low scores with incomplete checks render an amber **Incomplete Check** warning in both the web portal and Chrome extension instead of green **Low Risk**.
- **IP-Pinned SSRF Guard & HTML/JS Redirect Unwrapper:** Resolves DNS once per hop, blocks private/loopback/IPv4-mapped (`::ffff:127.0.0.1`)/CGNAT (`100.64.0.0/10`) IPs, pins `httpx` to the validated IP with `Host` + TLS `sni_hostname`, falls back from `HEAD` (`400/403/405/501` or `200 text/html`) to a `<= 32 KB` streaming `GET`, and unwraps `<meta http-equiv="refresh">` and JS redirects.
- **Extension & Web Portal Hardening:** Restricts CORS to exact `ALLOWED_EXTENSION_IDS` (no wildcard `chrome-extension://*` regex), stores JWTs strictly in `chrome.storage.session` (`TRUSTED_CONTEXTS`), defaults JWT expiry to `12 h`, and serves CSP + `nosniff` + `DENY` framing headers via [frontend/vercel.json](frontend/vercel.json).

---

## Leak-Free ML Accuracy & Latency Summary

Measured from [ml/eval_results.json](ml/eval_results.json) (see [docs/testing-qa.md](docs/testing-qa.md) for 95% Wilson CIs, URL-shape bias diagnostics, and the `50.1%` CSV template-leak audit):

| Benchmark | Samples | Precision | Recall | F1 | FPR | ROC-AUC |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **PhiUSIIL URL (3-way domain-grouped, `thr=50` / `val_opt=45`)** | `5,713` | `0.9781` / `0.9688` | `0.8842` / `0.8879` | `0.9288` / `0.9266` | `0.0181` / `0.0261` | `0.9771` |
| **Temporal Live vs. Benign — Stage A (Layer 1 ML only)** | `189` | `1.0000` | `0.7317` | `0.8451` | `0.0000` | `0.9731` |
| **Temporal — Stage B (Layer 1 + offline spoofing)** | `189` | `1.0000` | `0.8049` | `0.8919` | `0.0000` | `0.9780` |
| **Temporal — Stage C (Feeds OFF, live intel + WHOIS/`crt.sh`)** | `189` | `1.0000` | `0.7927` | `0.8844` | `0.0000` | `0.9399` |
| **Temporal — Stage D (Feeds OFF + Gemini, `N=40` sample)** | `40` | `1.0000` | `0.9500` | `0.9744` | `0.0000` | `0.9775` |
| **Temporal — Stage E (Feeds ON — source-overlap caveat\*)** | `189` | `1.0000` | `1.0000` | `1.0000` | `0.0000` | `1.0000` |
| **SMS/Email CSV (Template-grouped, `0` shared templates)** | `4,366` | `1.0000` | `0.8359` | `0.9106` | `0.0000` | `1.0000` |
| **Indian + Hinglish Holdout (`120` benign / `120` scam)** | `240` | `0.9917` | `1.0000` | `0.9959` | `0.0083` | `1.0000` |

\* *Temporal phishing URLs originate from OpenPhish/Phishunt; **Stages C & D (Feeds OFF)** reflect true zero-overlap generalization.*

- **Model-Only Inference Latency (ms):** URL XGBoost `0.66 ms` p50 (`1.51 ms` p95); `predict_url` + SHAP `7.88 ms` p50 (`10.56 ms` p95); Stage B `9.11 ms` p50 (`13.17 ms` p95); `predict_text` `3.78–6.99 ms` p50 (`7.15–9.37 ms` p95).
- **Warm End-to-End FastAPI Latency (`NFR-01`):** `1.39s–2.28s` across `/submit`, `/quick-scan`, `/feed`, and `/admin/analytics` with Neon PostgreSQL (all `< 3.0s` SLA).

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
