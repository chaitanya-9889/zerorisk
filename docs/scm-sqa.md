# ZeroRisk — Software Configuration Management (SCM) & Quality Assurance (SQA)

---

## 1. Software Configuration Management (SCM) Strategy

### 1.1 Branching & Integration Model
ZeroRisk follows a clean three-tier Git flow anchored in `chaitanya-9889/zerorisk`:
* **`main`:** Stable milestone releases aligned to verified sprint increments (never force-pushed).
* **`dev`:** Continuous integration branch receiving tested feature branches.
* **`feat/*`:** Short-lived, lowercase sprint feature branches cut from `dev` and merged back via verified commits/PRs.

```mermaid
flowchart LR
    subgraph MainLane["main (Stable Milestones)"]
        M0["7efacbc Initial commit"]
        M1["499ae57 Merge PR #1 (feat/ml-models)"]
        M2["90a43d3 Rebrand ZeroRisk + Portal"]
        M3["4be863c Weeks 9-10 Queue & Feed"]
        M4["Next Milestone (Weeks 11-12)"]
    end

    subgraph DevLane["dev (Integration Branch)"]
        D1["ec09301 Project plan & baseline"]
        D2["9476a50 feat/db-schema"]
        D3["f871990 feat/backend-api"]
        D4["b8b3b88 feat/frontend-portal"]
        D5["cd1d82f feat/multimodal-url-intel"]
    end

    subgraph FeatLanes["Short-Lived feat/* Branches"]
        F1["feat/db-schema"]
        F2["feat/ml-models (1bc469f)"]
        F3["feat/backend-api"]
        F4["feat/frontend-portal"]
        F5["feat/multimodal-url-intel"]
        F6["feat/analyst-queue-feed"]
        F7["feat/extension-admin-dashboard (Active)"]
    end

    M0 --> D1 --> D2
    F1 --> D2
    D2 --> F2 --> M1
    M1 --> F3 --> D3 --> F4 --> D4 --> M2
    M2 --> F5 --> D5 --> F6 --> M3
    M3 --> F7 --> M4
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
| **Admin Dashboard, Chrome MV3 Extension & SQA** | `feat/extension-admin-dashboard` | Current active branch | Extended `/admin/analytics`, stateless `/reports/quick-scan`, Recharts `AdminAnalyticsPage`, MV3 extension with right-click shield overlay, `docs/scm-sqa.md` |

### 1.3 Configuration & Secret Hygiene Policy
* **Ignored Paths (`.gitignore`):** `.env`, `backend/.env`, `ml/data/*.csv`, `.venv/`, `__pycache__/`, `*.pyc`, `node_modules/`, `frontend/dist/`, `.vscode/`, `.antigravity/`.
* **Environment Templates:** Tracked `.env.example` files in `backend/` and `frontend/` document required `ALL_CAPS` keys (`DATABASE_URL`, `JWT_SECRET_KEY`, `GEMINI_API_KEY`, `VITE_API_BASE_URL`) without ever storing live credentials.
* **Environment Separation:**
  * **Local Dev:** `backend/.env` + `backend\.venv` + Vite dev server (`http://localhost:5173`) + local unpacked Chrome extension (`http://127.0.0.1:8000`).
  * **Cloud Production (Free Tier):** Vercel Hobby (`VITE_API_BASE_URL` env var) + Render Free Web Service (`DATABASE_URL`, `JWT_SECRET_KEY`, `GEMINI_API_KEY` stored in Render secret env vars) + Neon PostgreSQL (`ap-southeast-1`).
* **Naming & Git Conventions:** `snake_case` for Python files/modules, `PascalCase` for React components, `ALL_CAPS` for `.env` keys, lowercase `feat/*` branches, and conventional commit prefixes (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).

---

## 2. Software Quality Assurance (SQA) Plan & Checklists

### 2.1 Sprint Verification Gates
1. **Backend Automated Test Gate (`pytest`):**
   * Executed via `backend\.venv\Scripts\python.exe -m pytest backend\tests`.
   * External calls (`whois.whois`, `httpx` Gemini REST API, `httpx` HEAD tracer, `socket.getaddrinfo`) are mocked offline for deterministic, fast execution.
   * Database integration tests create isolated UUID-tagged rows and clean up every `review_logs`, `risk_features`, `reports`, `whois_data`, and `users` row inside `finally:` blocks so Neon stays clean.
2. **Frontend Static & Build Gate (`eslint` + `vite build`):**
   * `npm --prefix frontend run lint` must exit with code `0` (no React Hooks or unused-symbol violations).
   * `npm --prefix frontend run build` must bundle cleanly with exit code `0`.
3. **Security & Resilience Verification:**
   * **RBAC (`401` / `403`):** Unauthenticated calls return `401`; standard `User` tokens receive `403` on `/analyst/queue`, `/reports/{id}/status`, and `/admin/analytics`; `Analyst` tokens receive `403` on `/admin/analytics`.
   * **SSRF & Upload Guardrails:** `url_intel.py` rejects non-HTTP(S) schemes and private/loopback/link-local IPs (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `localhost`) before any network call; `/reports/submit-image` validates MIME types (`400`) and enforces a 5 MB chunked read limit (`413`) while storing zero raw image bytes.
   * **Fault Tolerance:** WHOIS enforces a 3.0s timeout + safe fallback (`"WHOIS Unavailable / Privacy Protected"`); Gemini text verifier fails silently to Layer 1; Gemini Vision returns clean `503` on timeout/429/invalid JSON.
4. **Chrome Extension Manifest V3 Unpacked Gate:**
   * `extension/manifest.json` validates cleanly with zero build steps, zero local ML libraries, `activeTab`/`contextMenus`/`storage`/`scripting` permissions, Shadow DOM isolation, and safe `textContent` rendering (no XSS via raw `innerHTML`).

### 2.2 Updated Requirements Traceability Matrix (RTM)

| Req ID | Requirement Description | Implementation Modules | Test / Verification Artifact | Status |
| :--- | :--- | :--- | :--- | :--- |
| **FR-01** | Multi-channel submission (`url`, `sms`, `email`) via web portal | `backend/app/routers/reports.py`, `frontend/src/pages/ScanPage.jsx` | `backend/tests/test_api.py` | Verified |
| **FR-02** | 0–100 explainable ML risk score + top human-readable features + Layer 2 Gemini semantic refinement | `ml/predictor.py`, `backend/app/services/ai_verifier.py`, `frontend/src/components/RiskCard.jsx` | `backend/tests/test_ml.py`, `backend/tests/test_ai_verifier.py` | Verified |
| **FR-03** | Cached WHOIS lookup (7-day TTL, 3s timeout, privacy/unavailable fallback) | `backend/app/services/whois_service.py`, `backend/app/routers/whois.py` | `backend/tests/test_whois.py` | Verified |
| **FR-04** | Strict 5-state analyst review workflow & audit logging (`review_logs`) | `backend/app/services/lifecycle.py`, `backend/app/routers/analyst.py`, `frontend/src/pages/AnalystQueuePage.jsx` | `backend/tests/test_api.py`, `backend/tests/test_clustering_and_feed.py` | Verified |
| **FR-05** | Public searchable Community Threat Feed displaying `Confirmed` scams | `backend/app/routers/reports.py` (`/feed`), `frontend/src/pages/CommunityFeedPage.jsx` | `backend/tests/test_clustering_and_feed.py` | Verified |
| **FR-06** | Thin Chrome MV3 extension with active-tab scan & 1-click reporting | `extension/manifest.json`, `extension/popup.*`, `extension/background.js`, `backend/app/routers/reports.py` (`/quick-scan`) | `backend/tests/test_admin_and_extension.py`, Chrome Load Unpacked check | Implemented |
| **FR-07** | Admin analytics dashboard (volume, FP rate, 14-day trend, trending vectors) | `backend/app/routers/admin.py`, `frontend/src/pages/AdminAnalyticsPage.jsx` | `backend/tests/test_api.py`, `backend/tests/test_admin_and_extension.py` | Implemented |
| **UPG-01** | Multimodal Screenshot & QR Code Scanner with local `zxing-cpp` QR decoding | `backend/app/services/qr_decoder.py`, `backend/app/services/ai_verifier.py`, `backend/app/routers/reports.py` (`/submit-image`), `frontend/src/pages/ScanPage.jsx` | `backend/tests/test_image_scan.py` | Verified |
| **UPG-02** | Safe HEAD-only Redirect Unwrapper, SSRF guard & Punycode/Brand Lookalike detector | `backend/app/services/url_intel.py`, `frontend/src/components/RiskCard.jsx` | `backend/tests/test_url_intel.py` | Verified |
| **UPG-03** | Active Scam Wave Clustering across domain, UPI/contact & text similarity | `backend/app/services/clustering.py`, `backend/app/routers/analyst.py`, `backend/app/routers/reports.py` | `backend/tests/test_clustering_and_feed.py` | Verified |
| **UPG-04** | Right-click "Scan with ZeroRisk" Chrome Shield with in-page Shadow DOM Risk Card | `extension/background.js`, `extension/content_overlay.js`, `backend/app/routers/reports.py` (`/quick-scan`) | `backend/tests/test_admin_and_extension.py`, Manual MV3 verification | Implemented |
| **NFR-01** | Free-tier efficiency (<512 MB RAM, lightweight `joblib`, stateless `/quick-scan`, <=1000 char image summaries) | `ml/predictor.py`, `backend/app/routers/reports.py` | `backend/tests/test_admin_and_extension.py`, `vite build` | Implemented |
| **NFR-02** | Strict JWT RBAC (`User`, `Analyst`, `Admin`) + CORS isolation (`chrome-extension://*`) | `backend/app/core/security.py`, `backend/app/main.py`, `frontend/src/components/ProtectedRoute.jsx` | `backend/tests/test_api.py`, `backend/tests/test_admin_and_extension.py` | Verified |
| **NFR-03** | Graceful fault isolation on WHOIS timeouts, dead links, SSRF targets, and Gemini rate limits | `whois_service.py`, `url_intel.py`, `ai_verifier.py` | `test_whois.py`, `test_url_intel.py`, `test_ai_verifier.py`, `test_image_scan.py` | Verified |

### 2.3 Risk & Defect Resolution Log (Baseline `R-01` – `R-05` Alignment)
* **R-01 (WHOIS Rate Limits / Timeouts):** Mitigated in `whois_service.py` via `ThreadPoolExecutor` 3.0s timeout, `wait=False` cleanup, 7-day Neon cache, and safe `"WHOIS Unavailable / Privacy Protected"` feature signal.
* **R-02 (False Positives on Benign Messages & Cropped QRs):** Addressed across three iterations—(1) Layer 2 Gemini behavioral-intent calibration for passive bank receipts & OTPs, (2) brand-lookalike affix-chain matching to eliminate substring false positives (`pineapple`, `taxis`), and (3) deterministic local `zxing-cpp` QR decoding paired with neutral standard-UPI scoring rules.
* **R-03 (Solo Schedule & Scope Discipline):** Delivered via 2-week vertical slices keeping the Chrome extension thin (zero local ML) and reusing existing ML/WHOIS/URL-intel pipelines via stateless `/reports/quick-scan`.
* **R-04 (MV3 CORS & Host Permissions):** Configured `allow_origin_regex=r"^chrome-extension://.*$"` in `backend/app/main.py` and verified preflight `OPTIONS` headers in `pytest`.
* **R-05 (Render 512 MB Cold Starts & Storage Caps):** ML models warm once at FastAPI `lifespan` startup, `/submit-image` streams 64 KB chunks capped at 5 MB with zero raw bytes stored in Neon, and `/quick-scan` avoids bloating Neon `reports` during routine tab/context-menu checks.
