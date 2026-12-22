# ZeroRisk — Software Configuration Management (SCM) & Quality Assurance (SQA)

---

## 1. Software Configuration Management (SCM) Strategy

### 1.1 Branching & Integration Model
ZeroRisk follows a clean three-tier Git flow anchored in `chaitanya-9889/zerorisk`:
* **`main`:** Stable milestone releases aligned to verified sprint increments (never force-pushed).
* **`dev`:** Continuous integration branch receiving tested feature, fix, and documentation branches.
* **`feat/*`, `fix/*`, `docs/*`:** Short-lived, lowercase sprint branches cut from `dev` and merged back via verified commits/PRs.

```mermaid
flowchart LR
    subgraph MainLane["main (Stable Milestones)"]
        M0["7efacbc Initial commit"]
        M1["499ae57 Merge PR #1 (feat/ml-models)"]
        M2["90a43d3 Rebrand ZeroRisk + Portal"]
        M3["4be863c Weeks 9-10 Queue & Feed"]
        M4["4f9516f Pre-Release 3-Layer Sync"]
    end

    subgraph DevLane["dev (Integration Branch)"]
        D1["ec09301 Project plan & baseline"]
        D2["9476a50 feat/db-schema"]
        D3["f871990 feat/backend-api"]
        D4["b8b3b88 feat/frontend-portal"]
        D5["cd1d82f feat/multimodal-url-intel"]
        D6["99b3652 feat/extension-admin-dashboard"]
        D7["fadffbb feat/testing-qa"]
        D8["bca9e52 Layer 3 + URL Calibration"]
    end

    subgraph TopicLanes["Short-Lived feat/*, fix/* & docs/* Branches"]
        F1["feat/db-schema"]
        F2["feat/ml-models (1bc469f)"]
        F3["feat/backend-api"]
        F4["feat/frontend-portal"]
        F5["feat/multimodal-url-intel"]
        F6["feat/analyst-queue-feed"]
        F7["feat/extension-admin-dashboard"]
        F8["feat/testing-qa"]
        F9["feat/layer3-cloud-safe & fix/url-scoring-calibration"]
        F10["docs/final-sync (4f9516f)"]
        F11["docs/phase3-deploy-sync (Active)"]
    end

    M0 --> D1 --> D2
    F1 --> D2
    D2 --> F2 --> M1
    M1 --> F3 --> D3 --> F4 --> D4 --> M2
    M2 --> F5 --> D5 --> F6 --> M3
    M3 --> F7 --> D6 --> F8 --> D7 --> F9 --> D8 --> F10 --> M4
    M4 --> F11
```

### 1.2 Actual Increment, Branch & Commit History

| Increment / Sprint | Branch | Reference Commit(s) | Delivered Scope |
| :--- | :--- | :--- | :--- |
| **Repo Setup & Baseline Docs** | `main` / `dev` | `7efacbc`, `5caec60`, `ec09301` | Monorepo scaffold, `docs/project-plan.md`, WBS, Risk Register, and starter RTM |
| **Database Schema & Datasets** | `feat/db-schema` | `9476a50` | 5 core Neon PostgreSQL tables (`users`, `reports`, `risk_features`, `whois_data`, `review_logs`) and dataset registry |
| **Explainable ML Engine** | `feat/ml-models` | `1bc469f`, `499ae57` | `url_model.joblib` (XGBoost + TreeSHAP) and `text_model.joblib` (TF-IDF + Indian UPI/KYC signals) with `pytest` suite |
| **Backend REST API & WHOIS** | `feat/backend-api` | `f871990` | JWT RBAC, `/reports/submit`, `/whois/{domain}` (3s timeout + 7-day Neon cache), `/analyst/queue`, `/admin/analytics`, `docs/system-design.md`, `docs/behavioral-ui-design.md` |
| **React Portal & Layer 2 Gemini** | `feat/frontend-portal` | `b8b3b88`, `90a43d3` | React + Vite + Tailwind v4 portal (`ScanPage`, `MyReportsPage`, `RiskCard`), ZeroRisk rebrand, `ai_verifier.py` Gemini Layer 2, `docs/oo-architecture.md` |
| **Multimodal & URL Intel ($0 Upgrades)** | `feat/multimodal-url-intel` | `cd1d82f` | `POST /reports/submit-image`, local `zxing-cpp` + `pillow` QR decoder (`qr_decoder.py`), Gemini Vision calibration, safe HEAD-only redirect unwrapper & Punycode/lookalike detector (`url_intel.py`) |
| **Analyst Queue, Public Feed & Wave Clustering** | `feat/analyst-queue-feed` | `4be863c` | Pure-Python `clustering.py` (`domain`, `upi`, `contact`, `text_similarity`), `AnalystQueuePage`, public `CommunityFeedPage`, `docs/architecture-deployment.md` |
| **Admin Dashboard, Chrome MV3 Extension & SQA** | `feat/extension-admin-dashboard` | `99b3652` | Extended `/admin/analytics`, stateless `/reports/quick-scan`, Recharts `AdminAnalyticsPage`, MV3 extension with right-click shield overlay, `docs/scm-sqa.md` |
| **QA, Complexity & Selenium E2E Suite** | `feat/testing-qa` | `fadffbb` | `backend/requirements-dev.txt`, `test_qa_suite.py` (EP/BVA, Decision Table, white-box branches, `NFR-01` latency), `test_e2e_selenium.py` (`RUN_E2E=1`), `docs/testing-qa.md` |
| **Layer 3 Cloud Threat Intel & URL Calibration** | `feat/layer3-cloud-safe` / `fix/url-scoring-calibration` | `bca9e52` | OpenPhish/Phishunt feeds + gated `crt.sh` CT fallback + MV3 DOM audit & `captureVisibleTab` Visual Brand Check (`threat_intel.py`, `test_layer3_intel.py`); `PublicSuffixList` multi-TLD parsing, schemeless HTTPS-first probing, WHOIS domain-age & disposable-TLD calibration, rotating-mirror detector & bidirectional Layer 2 escalation (`test_url_calibration.py`); single-commit `/submit` & `<= 3` query `/admin/analytics` optimizations |
| **Deployment Configs & Doc Sync** | `docs/final-sync` | `4f9516f` | `render.yaml`, `frontend/vercel.json`, `CORS_ORIGINS`, Render dependency hygiene audit, initial 3-layer `README.md` & `docs/` sync |
| **Phase 3 Pre-Deploy Audit & Final Sync** | `docs/phase3-deploy-sync` | Current active branch | Final `render.yaml` (`branch: main`, `PYTHON_VERSION: "3.11.11"`, `sync: false`), `extension/README.md`, `docs/testing-qa.md` (`NFR-01` timings), `docs/scm-sqa.md`, `docs/architecture-deployment.md` & `README.md` final sync |

### 1.3 Configuration & Secret Hygiene Policy
* **Ignored Paths (`.gitignore`):** `.env`, `backend/.env`, `ml/data/*.csv`, `.venv/`, `__pycache__/`, `*.pyc`, `node_modules/`, `frontend/dist/`, `.vscode/`, `.antigravity/`.
* **Environment Templates & Hosting Blueprints:** Tracked `.env.example` files in `backend/` and `frontend/` document required `ALL_CAPS` keys (`DATABASE_URL`, `JWT_SECRET_KEY`, `GEMINI_API_KEY`, `GEMINI_MODEL`, `CORS_ORIGINS`, `VITE_API_BASE_URL`) without ever storing live credentials. `render.yaml` declares all backend secrets with `sync: false`; `frontend/vercel.json` manages SPA rewrites.
* **Environment Separation:**
  * **Local Dev:** `backend/.env` + `backend\.venv` + Vite dev server (`http://localhost:5173`) + local unpacked Chrome extension (`http://127.0.0.1:8000`).
  * **Cloud Production (Free Tier):** Vercel Hobby (`VITE_API_BASE_URL` env var) + Render Free Web Service (`DATABASE_URL`, `JWT_SECRET_KEY`, `GEMINI_API_KEY`, `GEMINI_MODEL`, `CORS_ORIGINS` stored in Render secret env vars) + Neon PostgreSQL (`ap-southeast-1`).
* **Naming & Git Conventions:** `snake_case` for Python files/modules, `PascalCase` for React components, `ALL_CAPS` for `.env` keys, lowercase topic branches (`feat/*`, `fix/*`, `docs/*`), and conventional commit prefixes (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).

---

## 2. Software Quality Assurance (SQA) Plan & Checklists

### 2.1 Sprint Verification Gates
1. **Backend Automated Test Gate (`pytest`):**
   * Test-only dependencies (`pytest`, `selenium`) are isolated in `backend/requirements-dev.txt` so production `backend/requirements.txt` stays lean on Render's 512 MB RAM tier.
   * Executed via `backend\.venv\Scripts\python.exe -m pytest backend\tests -v -s` (55 tests across 13 files; 4 Chrome Selenium E2E journeys gated behind `$env:RUN_E2E="1"`).
   * External calls (`whois.whois`, `httpx` Gemini REST API, `httpx` HEAD tracer, `openphish.com`, `phishunt.io`, `crt.sh`, `socket.getaddrinfo`) are mocked offline for deterministic, fast execution.
   * Database integration tests create isolated UUID-tagged rows and clean up every `review_logs`, `risk_features`, `reports`, `whois_data`, and `users` row inside `finally:` blocks so Neon stays clean.
2. **Frontend & Extension Static/Build Gates (`eslint`, `vite build`, `node --check`):**
   * `npm --prefix frontend run lint` must exit with code `0` (no React Hooks or unused-symbol violations).
   * `npm --prefix frontend run build` must bundle cleanly with exit code `0`.
   * `frontend/vercel.json`, `extension/manifest.json` must parse as valid JSON, and `extension/*.js` must pass `node --check`.
3. **Security & Resilience Verification:**
   * **RBAC (`401` / `403`):** Unauthenticated calls return `401`; standard `User` tokens receive `403` on `/analyst/queue`, `/reports/{id}/status`, and `/admin/analytics`; `Analyst` tokens receive `403` on `/admin/analytics`.
   * **SSRF & Upload Guardrails:** `url_intel.py` rejects non-HTTP(S) schemes and private/loopback/link-local IPs (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `localhost`) before any network call; `/reports/submit-image` validates MIME types (`400`) and enforces a 5 MB chunked read limit (`413`) while storing zero raw image bytes.
   * **Fault Tolerance:** WHOIS enforces a 3.0s timeout + safe fallback (`"WHOIS Unavailable / Privacy Protected"`); public threat feeds and `crt.sh` enforce 2.5s timeouts + 5-minute outage backoff; Gemini text verifier fails silently to Layer 1; Gemini Vision returns clean `503` on timeout/429/invalid JSON.
4. **Chrome Extension Manifest V3 Unpacked Gate:**
   * `extension/manifest.json` validates cleanly with zero build steps, zero local ML libraries, `activeTab`/`contextMenus`/`storage`/`scripting` permissions, Shadow DOM isolation, read-only DOM signals, `captureVisibleTab` Visual Brand Check, and safe `textContent` rendering (no XSS via raw `innerHTML`).

### 2.2 Updated Requirements Traceability Matrix (RTM)

| Req ID | Requirement Description | Implementation Modules | Test / Verification Artifact | Status |
| :--- | :--- | :--- | :--- | :--- |
| **FR-01** | Multi-channel submission (`url`, `sms`, `email`) via web portal | `backend/app/routers/reports.py`, `frontend/src/pages/ScanPage.jsx` | `test_api.py`, `test_qa_suite.py`, `test_e2e_selenium.py` (`E2E-01`) | Verified |
| **FR-02** | 0–100 explainable ML risk score + Gemini Layer 2 + PSL calibration | `ml/predictor.py`, `ml/features.py`, `ai_verifier.py`, `reports.py`, `RiskCard.jsx` | `test_ml.py`, `test_ai_verifier.py`, `test_url_calibration.py`, `test_qa_suite.py` | Verified |
| **FR-03** | Cached WHOIS lookup (7-day TTL, 3s timeout, privacy/unavailable fallback) | `backend/app/services/whois_service.py`, `backend/app/routers/whois.py` | `test_whois.py`, `test_qa_suite.py` | Verified |
| **FR-04** | Strict 5-state analyst review workflow & audit logging (`review_logs`) | `backend/app/services/lifecycle.py`, `backend/app/routers/analyst.py`, `AnalystQueuePage.jsx` | `test_api.py`, `test_clustering_and_feed.py`, `test_qa_suite.py`, `test_e2e_selenium.py` (`E2E-02`) | Verified |
| **FR-05** | Public searchable Community Threat Feed displaying `Confirmed` scams | `backend/app/routers/reports.py` (`/feed`), `CommunityFeedPage.jsx` | `test_clustering_and_feed.py`, `test_qa_suite.py`, `test_e2e_selenium.py` (`E2E-02`) | Verified |
| **FR-06** | Thin Chrome MV3 extension with active-tab scan & 1-click reporting | `extension/manifest.json`, `extension/popup.*`, `extension/background.js`, `/quick-scan` | `test_admin_and_extension.py`, `test_qa_suite.py`, `node --check` | Verified |
| **FR-07** | Admin analytics dashboard (volume, FP rate, 14-day trend, trending vectors) | `backend/app/routers/admin.py`, `AdminAnalyticsPage.jsx` | `test_api.py`, `test_admin_and_extension.py`, `test_e2e_selenium.py` (`E2E-04`) | Verified |
| **UPG-01** | Multimodal Screenshot & QR Code Scanner with local `zxing-cpp` QR decoding | `qr_decoder.py`, `ai_verifier.py`, `/submit-image`, `ScanPage.jsx` | `test_image_scan.py`, `test_qa_suite.py` | Verified |
| **UPG-02** | Safe HEAD-only Redirect Unwrapper, SSRF guard, HTTPS-first probe & Punycode/Brand Lookalike detector | `backend/app/services/url_intel.py`, `RiskCard.jsx` | `test_url_intel.py`, `test_url_calibration.py`, `test_qa_suite.py` | Verified |
| **UPG-03** | Active Scam Wave Clustering across domain, UPI/contact & text similarity | `backend/app/services/clustering.py`, `analyst.py`, `reports.py` | `test_clustering_and_feed.py`, `test_qa_suite.py` | Verified |
| **UPG-04** | Right-click "Scan with ZeroRisk" Chrome Shield with in-page Shadow DOM Risk Card | `extension/background.js`, `extension/content_overlay.js`, `/quick-scan` | `test_admin_and_extension.py`, `node --check` | Verified |
| **UPG-05** | Layer 3 Threat Feeds (OpenPhish/Phishunt, 6h TTL) & Gated `crt.sh` CT Fallback (24h LRU) | `backend/app/services/threat_intel.py`, `reports.py`, `RiskCard.jsx` | `test_layer3_intel.py` | Verified |
| **UPG-06** | Chrome MV3 Live DOM Security Audit & on-demand Visual Brand Check (`captureVisibleTab` -> Gemini Vision) | `extension/popup.js`, `extension/background.js`, `threat_intel.py`, `reports.py` | `test_layer3_intel.py` (`dom_signals`), `node --check` | Verified |
| **UPG-07** | Universal PSL multi-TLD calibration, hostname-vs-path separation & rotating-mirror escalation | `ml/features.py`, `ml/train_url.py`, `reports.py`, `ai_verifier.py`, `RiskCard.jsx` | `test_url_calibration.py`, `test_ml.py` | Verified |
| **NFR-01** | Free-tier efficiency (<512 MB RAM, lightweight `joblib`, `< 3.0s` endpoint SLA: `1.39s–2.28s` measured locally) | `ml/predictor.py`, `reports.py`, `admin.py`, `render.yaml`, `requirements-dev.txt` | `test_nfr01_endpoint_latency_under_3_seconds`, `vite build` | Verified |
| **NFR-02** | Strict JWT RBAC (`User`, `Analyst`, `Admin`) + dynamic `CORS_ORIGINS` & `chrome-extension://*` | `backend/app/core/security.py`, `backend/app/main.py`, `ProtectedRoute.jsx` | `test_api.py`, `test_qa_suite.py`, `test_admin_and_extension.py`, `test_e2e_selenium.py` (`E2E-03`) | Verified |
| **NFR-03** | Graceful fault isolation on WHOIS timeouts, dead links, SSRF targets, feeds/CT, and Gemini errors | `whois_service.py`, `url_intel.py`, `threat_intel.py`, `ai_verifier.py`, `qr_decoder.py` | `test_whois.py`, `test_url_intel.py`, `test_ai_verifier.py`, `test_layer3_intel.py`, `test_url_calibration.py` | Verified |

### 2.3 Risk & Defect Resolution Log (Baseline `R-01` – `R-05` Alignment)
* **R-01 (WHOIS Rate Limits / Timeouts):** Mitigated in `whois_service.py` via `ThreadPoolExecutor` 3.0s timeout, `wait=False` cleanup, 7-day Neon cache, safe `"WHOIS Unavailable / Privacy Protected"` feature signal, and gated Layer 3 `crt.sh` CT fallback.
* **R-02 (False Positives on Benign Messages, Educational Portals & Cropped QRs):** Addressed across four iterations—(1) Layer 2 Gemini behavioral-intent calibration for passive bank receipts & OTPs, (2) brand-lookalike affix-chain matching to eliminate substring false positives (`pineapple`, `taxis`), (3) deterministic local `zxing-cpp` QR decoding paired with neutral standard-UPI scoring rules, and (4) universal `PublicSuffixList` parsing, hostname-vs-path keyword isolation, HTTPS-first schemeless probing, and domain-age trust calibration (`bca9e52`).
* **R-03 (Solo Schedule & Scope Discipline):** Delivered via 2-week vertical slices keeping the Chrome extension thin (zero local ML) and reusing existing ML/WHOIS/URL-intel pipelines via stateless `/reports/quick-scan` and existing `/reports/submit-image`.
* **R-04 (MV3 & Production CORS / Host Permissions):** Configured dynamic `CORS_ORIGINS` merging plus `allow_origin_regex=r"^chrome-extension://.*$"` in `backend/app/main.py` and verified preflight `OPTIONS` headers in `pytest`.
* **R-05 (Render 512 MB Cold Starts, Storage Caps & Latency SLA):** Isolated `pytest`/`selenium` in `backend/requirements-dev.txt`, kept ML artifacts under 140 KB combined (`url_model.joblib` ~50 KB + `text_model.joblib` ~89 KB), capped threat feeds at 10k lines/feed and CT cache at 500 domains, optimized `/submit` to 1 DB commit and `/admin/analytics` to `<= 3` SQL queries (`NFR-01` measured `1.39s–2.28s`, all `< 3.0s`), streamed 64 KB image chunks capped at 5 MB with zero raw bytes stored in Neon, and omitted DB inserts on `/quick-scan`.
