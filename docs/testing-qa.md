# ZeroRisk — Verification, Validation & Quality Assurance (BACSE204 Exp. 10)

---

## 1. Verification & Validation Strategy

ZeroRisk applies a multi-layered QA pyramid matching iterative-incremental delivery while respecting $0 free-tier boundaries:

1. **Static & Build Gates (Frontend):** ESLint (`eslint .`) and Vite production bundling (`vite build`) verify hook discipline, clean imports, and zero-error bundles.
2. **Unit & White-Box Tests (`pytest`):** Offline tests exercise internal control-flow branches across URL intelligence (`url_intel.py`), Layer 3 threat feeds/CT fallback/DOM signals (`threat_intel.py`), universal PSL multi-TLD calibration & mirror detection (`ml/features.py`, `reports.py`), scam wave clustering (`clustering.py`), local `zxing-cpp` QR decoding (`qr_decoder.py`), and WHOIS caching (`whois_service.py`).
3. **Black-Box API & Integration Tests (`pytest` + `FastAPI TestClient`):** Equivalence Partitioning (EP), Boundary Value Analysis (BVA), and Decision Table tests verify schema limits, MIME/upload guardrails, JWT RBAC (`401`/`403`), Layer 3 confidence-gated escalation, and the strict 5-state lifecycle against Neon PostgreSQL with deterministic `finally:` row cleanup.
4. **Non-Functional Latency Benchmark (`NFR-01`):** Wall-clock timing checks assert core scoring, feed, and analytics endpoints complete under the `< 3.0s` SLA.
5. **Selenium 4 End-to-End Browser Tests (`RUN_E2E=1`):** Headless/headed Chrome journeys via Selenium Manager verify full user, analyst, RBAC, public feed, and Recharts admin workflows against live FastAPI + Vite servers.

### 1.1 Backend Test Suite Inventory (`backend/tests/` — 13 Files, 55 Tests)

| Test File | Scope & Verification Target | Network Mode |
| :--- | :--- | :--- |
| `test_database.py` | DB schema initialization, `/health`, and `/health/db` Neon ping | Neon PostgreSQL |
| `test_ml.py` | Layer 1 XGBoost URL TreeSHAP + TF-IDF Indian SMS/email classification latency | Fully offline |
| `test_whois.py` | 7-day Neon WHOIS cache hit/miss, 3s timeout, and privacy fallback | Mocked WHOIS + Neon |
| `test_ai_verifier.py` | Layer 2 Gemini semantic prompting, 429/timeout fallback, and ambiguous escalation | Mocked Gemini + Neon |
| `test_url_intel.py` | Safe HEAD redirect unwrapper, SSRF private-IP block, Punycode, and brand lookalikes | Mocked DNS/HTTP + Neon |
| `test_image_scan.py` | Local `zxing-cpp` UPI/URL QR decoding, 5 MB/MIME validation, Gemini Vision scan | Mocked Gemini + Neon |
| `test_clustering_and_feed.py` | Pure-Python domain/UPI/phone/text clustering, `/analyst/queue`, Confirmed `/feed` | Mocked ML/Gemini + Neon |
| `test_admin_and_extension.py` | `GET /admin/analytics` SQL telemetry, stateless `/quick-scan`, `chrome-extension://*` CORS | Mocked external + Neon |
| `test_layer3_intel.py` | OpenPhish/Phishunt feed matching, gated `crt.sh` CT fallback, `dom_signals` evaluation | Mocked HTTP/WHOIS + Neon |
| `test_url_calibration.py` | `PublicSuffixList` multi-TLD parsing, schemeless HTTPS probing, domain-age calibration, rotating mirrors, bidirectional Layer 2 escalation | Mocked external + Neon |
| `test_qa_suite.py` | Formal EP/BVA, 5-state RBAC Decision Table, White-box branch coverage, `NFR-01` latency `< 3.0s` | Mocked external + Neon |
| `test_e2e_selenium.py` | 4 Chrome Selenium 4 UI journeys (`E2E-01`..`E2E-04`, gated behind `RUN_E2E=1`) | Live FastAPI + Vite + Chrome |

*(Plus `test_api.py`, covering OpenAPI/CORS headers and full end-to-end RBAC, lifecycle, feed, and analytics integration against Neon.)*

### Execution Commands (Windows PowerShell)

```powershell
# 1. Install test-only dependencies in local venv (kept out of production requirements.txt)
backend\.venv\Scripts\python.exe -m pip install -r backend\requirements-dev.txt

# 2. Run offline backend unit, QA, and API integration suites (with latency output)
backend\.venv\Scripts\python.exe -m pytest backend\tests -v -s

# 3. Run Selenium 4 E2E suite (requires FastAPI on :8000 and Vite on :5173)
$env:RUN_E2E="1"
backend\.venv\Scripts\python.exe -m pytest backend\tests\test_e2e_selenium.py -v

# 4. Run frontend lint & production build checks
npm --prefix frontend run lint
npm --prefix frontend run build
```

---

## ML Accuracy & Generalization Benchmarks

> Measured directly from [ml/eval_results.json](file:///c:/Users/chait/projects/zerorisk/ml/eval_results.json) (generated `2026-12-22T13:16:27Z` against reproducible snapshot [ml/eval_temporal_snapshot.json](file:///c:/Users/chait/projects/zerorisk/ml/eval_temporal_snapshot.json)). Rerun via: `backend\.venv\Scripts\python.exe -m ml.evaluate --use-snapshot ml\eval_temporal_snapshot.json --run-full-ablation --gemini-sample 40 --write-report ml\eval_results.json`.

### Headline Clean Generalization Results

1. **Unseen-Domain URL Test (`N=5,713`, 3-way split, `0` shared domains):** **97.8% precision, 88.4% recall, 1.8% FPR (0.977 ROC-AUC)** at `thr=50` (`96.9%` prec / `88.8%` rec / `2.6%` FPR at validation-frozen `val_opt=45`).
2. **Newer Live Temporal URLs — Feeds OFF (`N=189`):** **73.2% recall** (ML alone, Stage A) → **80.5% recall** (+ offline spoofing, Stage B), **0.0% FPR**. Live WHOIS/redirect probing (Stage C, **79.3% recall**) did **not** improve recall on this snapshot due to dead or privacy-redacted phishing domains.

### 1. URL Shape Diagnostic (PhiUSIIL vs. Real-World Holdouts)

| Dataset | Samples | Root-Only Path (%) | Has Query String (%) | Median URL Length |
| :--- | :---: | :---: | :---: | :---: |
| PhiUSIIL Legitimate | `20,000` | `100.0%` | `0.0%` | `27.0` |
| PhiUSIIL Phishing | `20,000` | `71.2%` | `6.1%` | `34.0` |
| `ml/eval_benign_urls.json` (real-world benign) | `107` | `2.8%` | `57.0%` | `52.0` |
| Live Temporal Phishing Snapshot | `82` | `82.9%` | `3.7%` | `35.0` |

### 2. Core Leak-Free Model Benchmarks (95% Wilson CIs)

| Benchmark | Split / Overlap Guard | Samples | Prec [95% CI] | Rec [95% CI] | F1 | FPR [95% CI] | ROC-AUC | Thr=50 / Val-Opt |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **PhiUSIIL URL (70/15/15 Domain-Grouped)** | `0` shared domains (`tr=28,244`, `val=6,043`, `te=5,713`; `tv=0, tt=0, vt=0`) | `5,713` | `0.9781` `[0.972, 0.983]` | `0.8842` `[0.872, 0.896]` | `0.9288` | `0.0181` `[0.014, 0.024]` | `0.9771` | `thr=50` (saved model: `49.2 KB`) |
| **PhiUSIIL URL (Validation-Frozen Thr)** | Same 3-way test split; threshold `45` chosen on validation (`FPR <= 0.05`) | `5,713` | `0.9688` `[0.961, 0.975]` | `0.8879` `[0.876, 0.899]` | `0.9266` | `0.0261` `[0.021, 0.033]` | `0.9771` | `val_opt=45` |
| **SMS/Email CSV (Template-Grouped)** | `0` shared normalized templates (`tr=24,820`, `te=4,366`) | `4,366` | `1.0000` `[0.998, 1.000]` | `0.8359` `[0.819, 0.852]` | `0.9106` | `0.0000` `[0.000, 0.002]` | `1.0000` | `thr=50` (`tn=2459, fp=0, fn=313, tp=1594`) |

### 3. Temporal URL Ablation — Zero-Overlap Generalization (`82` Live Phishing + `107` Benign, Feeds OFF)

| Stage | Active Layers | Threat Feeds | Prec [95% CI] | Rec [95% CI] | F1 | FPR [95% CI] | ROC-AUC | Notes |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Stage A** | Layer 1 ML only (`predict_url`) | OFF | `1.0000` `[0.940, 1.000]` | `0.7317` `[0.627, 0.816]` | `0.8451` | `0.0000` `[0.000, 0.035]` | `0.9731` | `thr=50` & `val_opt=45`; `thr=30`: Rec `0.7683`, F1 `0.8690` |
| **Stage B** | Layer 1 + Offline Spoofing/Lookalike | OFF | `1.0000` `[0.945, 1.000]` | `0.8049` `[0.706, 0.876]` | `0.8919` | `0.0000` `[0.000, 0.035]` | `0.9780` | `+7.3 pp` recall uplift offline; `thr=30`: Rec `0.8415`, F1 `0.9139` |
| **Stage C** | Stage B + Live URL Intel + WHOIS/`crt.sh` | OFF | `1.0000` `[0.944, 1.000]` | `0.7927` `[0.693, 0.866]` | `0.8844` | `0.0000` `[0.000, 0.035]` | `0.9399` | Did not beat Stage B recall on this snapshot due to dead/redacted phishing domains (`0` FP after `.bank.in` fix) |

### 4. Methodology Notes, Caveated Checks & Internal Development Holdouts

- **Benign Code-Overlap Audit (`19` hostnames):** Among `ml/eval_benign_urls.json`, **19 hostnames** also appear in app/ML reference brand lists (`BRAND_OFFICIAL_DOMAINS` in `url_intel.py` and/or `TRUSTED_OFFICIAL_DOMAINS` in `text_features.py`). `ml/evaluate.py` now audits this automatically (`benign_code_overlap_audit`) and reports an additional strict **Zero-Code-Overlap Temporal Subset** excluding those benign hostnames when rerun locally.
- **Stage D — Exploratory 40-URL Gemini Subsample (`Feeds OFF`, `N=40`):** Observed `95.0%` recall (`19/20` phishing, `20/20` benign, F1 `0.9744`, ROC-AUC `0.9775`), **with a wide 95% Wilson CI `[76.4%–99.1%]` (FPR CI `[0.0%–16.1%]`)**. Treat as exploratory rather than a headline accuracy claim. Because `ml/eval_ablation_cache.json` is gitignored (`gemini_cache_hits=40` in the saved run), pass `--refresh-stage-c` to force fresh live Gemini calls.
- **Stage E — Circular Feed-Integration Sanity Check (`Feeds ON`, `N=189`):** Observed `100.0%` precision/recall (`tn=107, fp=0, fn=0, tp=82`). This is a **circular feed-integration sanity check** — **not** generalization accuracy — because temporal phishing URLs originate from OpenPhish/Phishunt.
- **Indian + Hinglish Message Set (`240` msgs — Internal Development Holdout):** Observed `0.9917` precision (`[0.955, 0.999]`), `1.0000` recall (`[0.969, 1.000]`), `0.9959` F1, `0.0083` FPR (`tn=119, fp=1, fn=0, tp=120`; `thr=30`: `0.9756` prec, `1.0000` rec, `0.0250` FPR). Because this set was iterated alongside text rule/model tuning, treat it as an **internal development holdout** to be validated against a fresh blind external collection.
- **Public CSV Corpus-Artifact Audit:** Across `30,010` raw rows (`india_spam_sms.csv` + `phishing_legit_dataset_KD_10000.csv`), auditing found **`824` exact duplicates**, **`14,182` near-duplicate template rows** (`15,004` unique normalized templates), and **`50.1%` random-split test template overlap** with training rows. Near-100% accuracy on standard random splits reflects repeated phrasing templates and corpus artifacts rather than real-world adversarial difficulty.

### 5. Latency Separation: Model-Only (ms) vs. Warm End-to-End API & Ablation (s)

| Tier | Measurement Scope | Unit | p50 | p95 | SLA / Notes |
| :--- | :--- | :---: | :---: | :---: | :--- |
| PhiUSIIL XGBoost (`url_domain_grouped`) | Feature extraction + XGBoost inference only | `ms` | `0.572` | `0.835` | `< 50 ms` |
| Layer 1 URL Model (`predict_url`, Stage A) | Full `predict_url` + TreeSHAP explanations | `ms` | `5.287` | `6.675` | `< 50 ms` |
| Layer 1 + Offline Spoofing (Stage B) | `predict_url` + `inspect_domain_spoofing` | `ms` | `6.126` | `9.011` | `< 50 ms` |
| Layer 1 Text Model (`predict_text`, CSV / India) | TF-IDF + signal rules + LogReg only | `ms` | `3.514` / `6.986` | `6.779` / `9.238` | `< 50 ms` |
| **Warm End-to-End FastAPI (`NFR-01`)** | URL/SMS `/submit`, `/quick-scan`, `/feed`, `/admin/analytics` w/ Neon | `s` | `1.39–2.28` | — | **All `< 3.0 s` NFR-01** |
| Stage C Ablation (Feeds OFF, live WHOIS/`crt.sh`) | Uncached live redirect trace + WHOIS/`crt.sh` | `s` | `3.32` | `6.297` | External WHOIS/DNS |
| Stage D Ablation (Feeds OFF + Gemini, `N=40` sample) | Stage C + cached/live Gemini REST | `s` | `2.757` | `8.498` | External LLM (`40` cache hits in saved JSON) |
| Stage E Ablation (Feeds ON) | Stage C + in-memory TTL threat feed lookup | `s` | `3.32` | `6.297` | `< 1 ms` feed lookup overhead |

---

## 2. Black-Box Test Design Tables

### 2.1 Equivalence Partitioning (EP) & Boundary Value Analysis (BVA)

| Target Module / Endpoint | Parameter / Partition | Tested Boundary & Representative Inputs | Expected Output / Status | Test Reference |
| :--- | :--- | :--- | :--- | :--- |
| `POST /reports/submit` & `/reports/quick-scan` | Empty / whitespace `content` | `""`, `"   \n\t  "` | `422 Unprocessable Entity` | `test_blackbox_ep_bva_text_url_and_risk_bands` |
| `POST /reports/submit` | Invalid / disallowed `channel` | `"ftp"`, `"whatsapp"`, `"image"` | `422 Unprocessable Entity` | `test_blackbox_ep_bva_text_url_and_risk_bands` |
| `POST /reports/submit` & `/quick-scan` | Minimal & nominal valid inputs | `url`: `"qa-xxxx.io"`, `sms`: `"hi"`, `email`: `"Verify your payroll login"` | `201 Created` (`/submit`), `200 OK` (`/quick-scan`) | `test_blackbox_ep_bva_text_url_and_risk_bands` |
| `ReportSubmitRequest.content` | Upper length boundary (`max_length=20000`) | `"x" * 20000` (at limit) vs. `"x" * 20001` (over limit) | `20000` -> `201`/`200`; `20001` -> `422` | `test_blackbox_ep_bva_text_url_and_risk_bands` |
| `_compute_risk_level()` (`reports.py`) | Risk score bands (`0–100`) | `0.0`, `29.0`, `29.9` (`Low`); `30.0`, `69.0`, `69.9` (`Medium`); `70.0`, `100.0` (`High`) | Exact band `"Low"` / `"Medium"` / `"High"` | `test_blackbox_ep_bva_text_url_and_risk_bands` |
| `POST /reports/submit-image` | Allowed & unsupported MIME types | `image/png`, `image/jpeg`, `image/webp` vs. `text/plain`, `application/pdf` | Allowed -> `201`; unsupported -> `400` | `test_blackbox_ep_bva_image_upload_mime_and_size` |
| `POST /reports/submit-image` | 5 MB upload cap (`5,242,880` bytes) | `5 * 1024 * 1024` bytes (exact) vs. `(5 * 1024 * 1024) + 1` bytes | Exact -> `201`; `+1` byte -> `413` (0 DB rows added) | `test_blackbox_ep_bva_image_upload_mime_and_size` |

### 2.2 Decision Table — 5-State Report Lifecycle & RBAC Matrix

| Rule | Caller Role | Endpoint / Action | Current State | Target State | Expected HTTP | Expected Side Effects |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **DT-01** | Unauthenticated | `/submit`, `/quick-scan`, `/analyst/queue`, `/admin/analytics` | N/A | N/A | `401` | Request blocked before handler |
| **DT-02** | `User` | `GET /analyst/queue`, `GET /admin/analytics`, `PATCH /status` | `Auto-scored` | `Under Review` | `403` | No state change or review log |
| **DT-03** | `Analyst` | `GET /admin/analytics` | N/A | N/A | `403` | Admin telemetry protected |
| **DT-04** | `Analyst` / `Admin` | `PATCH /reports/{id}/status` | `Auto-scored` | `Confirmed` or `False Positive` | `400` | Must claim `Under Review` first |
| **DT-05** | `Analyst` / `Admin` | `PATCH /reports/{id}/status` | `Auto-scored` | `Under Review` | `200` | `ReviewLog` entry appended |
| **DT-06** | `Analyst` / `Admin` | `PATCH /reports/{id}/status` | `Under Review` | `Confirmed` | `200` | `ReviewLog` persisted; visible on public `/feed` |
| **DT-07** | `Analyst` / `Admin` | `PATCH /reports/{id}/status` | `Under Review` | `False Positive` | `200` | `ReviewLog` persisted; excluded from `/feed`; updates FP rate |
| **DT-08** | `Analyst` / `Admin` | `PATCH /reports/{id}/status` | `Confirmed` or `False Positive` | Any state | `400` | Terminal states locked against edits |

---

## 3. White-Box Testing & McCabe Cyclomatic Complexity $V(G)$

Complexity is computed directly from source control-flow decision points ($P$: `if`, `elif`, `for`, `while`, `except`, `and`, `or`, ternary `if/else`, and comprehension conditions) using $V(G) = P + 1$.

### 3.1 Cyclomatic Complexity Inventory (Source-Verified)

| Module | Function | Decision Points ($P$) | $V(G) = P + 1$ | Risk Rating | Basis Test Cases Mapped |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `ml/predictor.py` | `_select_top_explanations` | 13 | **14** | Moderate (11–20) | `test_ml.py` (risky vs. safe cues & min-3 padding) |
| `ml/predictor.py` | `predict_url` | 4 | **5** | Low (1–10) | `test_ml.py` (valid, empty error, SHAP contribs) |
| `ml/predictor.py` | `predict_text` | 11 | **12** | Moderate (11–20) | `test_ml.py` (signals, meaningful terms, empty match) |
| `backend/app/services/lifecycle.py` | `transition_report_status` | 3 | **4** | Low (1–10) | `test_qa_suite.py` (`DT-04`..`DT-08`), `test_api.py` |
| `backend/app/services/lifecycle.py` | `build_report_detail_response` | 8 | **9** | Low (1–10) | `test_url_intel.py`, `test_image_scan.py` |
| `backend/app/services/url_intel.py` | `_check_ssrf_target` | 15 | **16** | Moderate (11–20) | `test_whitebox_url_intel_branches`, `test_url_intel.py` |
| `backend/app/services/url_intel.py` | `_token_matches_brand` | 16 | **17** | Moderate (11–20) | `test_url_intel.py` (leetspeak, affixes, no false positives) |
| `backend/app/services/url_intel.py` | `inspect_domain_spoofing` | 25 | **26** | High (21+) | `test_whitebox_url_intel_branches`, `test_url_intel.py` |
| `backend/app/services/url_intel.py` | `analyze_url_intel` | 31 | **32** | High (21+) | `test_whitebox_url_intel_branches`, `test_url_intel.py` |
| `backend/app/services/clustering.py` | `_extract_domain_signature` | 20 | **21** | High (21+) | `test_whitebox_clustering_branches`, `test_clustering_and_feed.py` |
| `backend/app/services/clustering.py` | `_extract_upi_vpa` | 10 | **11** | Moderate (11–20) | `test_whitebox_clustering_branches`, `test_clustering_and_feed.py` |
| `backend/app/services/clustering.py` | `_texts_similar` | 5 | **6** | Low (1–10) | `test_whitebox_clustering_branches` |
| `backend/app/services/clustering.py` | `attach_wave_clusters` | 30 | **31** | High (21+) | `test_whitebox_clustering_branches`, `test_clustering_and_feed.py` |
| `backend/app/services/whois_service.py` | `normalize_domain` | 10 | **11** | Moderate (11–20) | `test_whitebox_whois_service_...`, `test_whois.py` |
| `backend/app/services/whois_service.py` | `lookup_whois` | 8 | **9** | Low (1–10) | `test_whitebox_whois_service_...`, `test_whois.py` |
| `backend/app/services/qr_decoder.py` | `_parse_qr_payload` | 4 | **5** | Low (1–10) | `test_image_scan.py` (UPI, URL, text payloads) |
| `backend/app/services/qr_decoder.py` | `decode_qr_payloads` | 12 | **13** | Moderate (11–20) | `test_image_scan.py` (direct, low-contrast retry, invalid) |

> [!NOTE]
> Functions exceeding $V(G) = 20$ (`analyze_url_intel`, `inspect_domain_spoofing`, `attach_wave_clusters`, `_extract_domain_signature`) have dedicated white-box branch suites in `test_qa_suite.py`, `test_url_intel.py`, and `test_clustering_and_feed.py` covering every conditional path and fallback.

### 3.2 Control Flow Graph — `transition_report_status()` (`backend/app/services/lifecycle.py`)

```mermaid
flowchart TD
    N1["N1: Read previous_status and allowed_targets"] --> N2{"N2: new_status not in allowed_targets?"}
    N2 -->|"True (Invalid)"| N3{"N3: not allowed_targets (Terminal)?"}
    N2 -->|"False (Valid)"| N7["N7: Update status, create ReviewLog, commit"]
    N3 -->|"True"| N4["N4: Build terminal-state error message"]
    N3 -->|"False"| N5a{"N5a: for s in allowed_targets?"}
    N5a -->|"Next item"| N5b["N5b: Format s.value"]
    N5b --> N5a
    N5a -->|"Done"| N5c["N5c: Build invalid-transition message"]
    N4 --> N6["N6: Raise HTTPException 400"]
    N5c --> N6
    N6 --> N8["N8: Exit"]
    N7 --> N8
```

* **Nodes ($N$):** `10` (`N1`, `N2`, `N3`, `N4`, `N5a`, `N5b`, `N5c`, `N6`, `N7`, `N8`)
* **Edges ($E$):** `12` (`N1->N2`, `N2->N3`, `N2->N7`, `N3->N4`, `N3->N5a`, `N5a->N5b`, `N5b->N5a`, `N5a->N5c`, `N4->N6`, `N5c->N6`, `N6->N8`, `N7->N8`)
* **Verification:**
  $$V(G) = E - N + 2 = 12 - 10 + 2 = 4$$
  $$V(G) = P + 1 = 3 + 1 = 4 \quad (\text{2 } \texttt{if} \text{ checks + 1 generator } \texttt{for})$$

---

## 4. Non-Functional Performance & Free-Tier Budget (`NFR-01`)

`test_nfr01_endpoint_latency_under_3_seconds` warms the FastAPI lifespan ML models and Neon pool (`/health/db`), mocks external network hops (WHOIS/Gemini/HEAD), and enforces `< 3.0s` per endpoint:

| Endpoint | Measurement Scope | SLA Target | Observed Local PowerShell Timing |
| :--- | :--- | :---: | :--- |
| `POST /reports/submit` (`url`) | URL ML + mocked intel/WHOIS + single-commit Neon insert | `< 3.0s` | **1.73s** (Pass) |
| `POST /reports/submit` (`sms`) | TF-IDF text ML + mocked Gemini + single-commit Neon insert | `< 3.0s` | **2.28s** (Pass) |
| `POST /reports/quick-scan` (`url`) | Stateless URL ML + mocked intel/WHOIS (0 report writes) | `< 3.0s` | **1.39s** (Pass) |
| `GET /reports/feed` | Confirmed query + wave clustering | `< 3.0s` | **1.44s** (Pass) |
| `GET /admin/analytics` | `<= 3` SQL queries (unified aggregation + vectors + wave summary) | `< 3.0s` | **1.84s** (Pass) |

**Free-Tier Resource Guardrails:**
* **Render (512 MB RAM):** Lightweight `joblib` models loaded once at startup; streaming 64 KB image upload chunks capped at 5 MB; zero headless browser dependencies in production `requirements.txt` (`selenium` isolated in `requirements-dev.txt`).
* **Neon PostgreSQL:** `quick-scan` omits report persistence; `submit-image` stores `<= 1000`-char text summaries only (zero raw image bytes/base64); all QA & E2E tests delete seeded records in `finally:` blocks.

---

## 5. Selenium 4 E2E Specification & Final RTM

### 5.1 Selenium End-to-End Journeys (`backend/tests/test_e2e_selenium.py`)

| Test ID | Journey | Preconditions | Verification Steps & Assertions | Guaranteed Cleanup |
| :--- | :--- | :--- | :--- | :--- |
| **E2E-01** | User Auth & Lookalike URL Scan -> Risk Card | Seeded `User`, FastAPI `:8000`, Vite `:5173` | Login at `/login` -> submit `https://paypa1-secure-verify-e2e-*.xyz/login` on `/scan` -> assert `risk-card`, `risk-score-value`, `risk-features-list`, `whois-panel`, `url-intel-panel` -> confirm listed on `/my-reports` | `finally:` deletes `review_logs`, `risk_features`, `reports`, `whois_data`, and seeded `users` |
| **E2E-02** | Analyst Triage -> Confirm Scam -> Public Feed | Report from `E2E-01`, seeded `Analyst` | Login as `Analyst` -> filter `/analyst` -> Claim for Review -> enter audit note -> Confirm Scam -> logout -> visit `/feed` unauthenticated -> search token -> verify defanged `[.]` text with zero clickable `<a href>` | Same `finally:` teardown |
| **E2E-03** | Standard User RBAC 403 UI Blocking | Seeded `User` | Login as `User` -> visit `/analyst` & `/admin` -> assert `access-denied-card` (`Access Restricted (403)`) and absence of verdict/chart controls | Same `finally:` teardown |
| **E2E-04** | Admin Analytics Dashboard & Charts | Seeded `Admin` | Login as `Admin` -> visit `/admin` -> wait for `admin-kpi-grid` and `.recharts-wrapper svg` inside `admin-charts-grid` -> assert zero uncaught `SEVERE` browser errors | Same `finally:` teardown |

### 5.2 Final Requirements Traceability Matrix (RTM)

| Req ID | Requirement | Implementation Modules | Automated `pytest` Cases | Selenium E2E | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **FR-01** | Multi-channel submission (`url`, `sms`, `email`) | `backend/app/routers/reports.py`, `frontend/src/pages/ScanPage.jsx` | `test_api.py`, `test_qa_suite.py` (EP/BVA) | `E2E-01` | Verified |
| **FR-02** | 0–100 explainable ML risk score + Gemini Layer 2 + PSL calibration | `ml/predictor.py`, `ml/features.py`, `ai_verifier.py`, `reports.py`, `RiskCard.jsx` | `test_ml.py`, `test_ai_verifier.py`, `test_url_calibration.py`, `test_qa_suite.py` | `E2E-01` | Verified |
| **FR-03** | Cached WHOIS lookup (7-day TTL, 3s timeout, safe fallback) | `backend/app/services/whois_service.py`, `backend/app/routers/whois.py` | `test_whois.py`, `test_qa_suite.py` (white-box) | `E2E-01` | Verified |
| **FR-04** | Strict 5-state analyst lifecycle & audit trail | `backend/app/services/lifecycle.py`, `analyst.py`, `AnalystQueuePage.jsx` | `test_api.py`, `test_clustering_and_feed.py`, `test_qa_suite.py` (decision table) | `E2E-02` | Verified |
| **FR-05** | Searchable public Community Feed (`Confirmed` only) | `backend/app/routers/reports.py` (`/feed`), `CommunityFeedPage.jsx` | `test_clustering_and_feed.py`, `test_qa_suite.py` | `E2E-02` | Verified |
| **FR-06** | Thin Chrome MV3 extension + stateless `/quick-scan` | `extension/manifest.json`, `extension/popup.*`, `reports.py` | `test_admin_and_extension.py`, `test_qa_suite.py` | — (MV3 Unpacked) | Verified |
| **FR-07** | Admin analytics dashboard (Recharts & SQL metrics) | `backend/app/routers/admin.py`, `AdminAnalyticsPage.jsx` | `test_api.py`, `test_admin_and_extension.py` | `E2E-04` | Verified |
| **UPG-01** | Multimodal Image & QR Scanner (`zxing-cpp` + Gemini Vision) | `qr_decoder.py`, `ai_verifier.py`, `reports.py` (`/submit-image`), `ScanPage.jsx` | `test_image_scan.py`, `test_qa_suite.py` (MIME & 5 MB BVA) | — | Verified |
| **UPG-02** | Safe HEAD Redirect Unwrapper, SSRF Guard, HTTPS-First Probe & Lookalike/Punycode | `backend/app/services/url_intel.py`, `RiskCard.jsx` | `test_url_intel.py`, `test_url_calibration.py`, `test_qa_suite.py` (white-box) | `E2E-01` | Verified |
| **UPG-03** | Active Scam Wave Clustering (`domain`, `upi`, `contact`, `text`) | `backend/app/services/clustering.py`, `analyst.py`, `reports.py` | `test_clustering_and_feed.py`, `test_qa_suite.py` (white-box) | `E2E-02` | Verified |
| **UPG-04** | Right-Click "Scan with ZeroRisk" Shadow DOM Chrome Shield | `extension/background.js`, `extension/content_overlay.js` | `test_admin_and_extension.py` (CORS + `/quick-scan`) | — (MV3 Unpacked) | Verified |
| **UPG-05** | Layer 3 Threat Feeds (OpenPhish/Phishunt) & Gated `crt.sh` CT Fallback | `backend/app/services/threat_intel.py`, `reports.py`, `RiskCard.jsx` | `test_layer3_intel.py` | — | Verified |
| **UPG-06** | Chrome MV3 Live DOM Security Audit & On-Demand Visual Brand Check | `extension/popup.js`, `extension/background.js`, `threat_intel.py`, `reports.py` | `test_layer3_intel.py` (`dom_signals`) | — (MV3 Unpacked) | Verified |
| **UPG-07** | Universal PSL Multi-TLD Calibration, Hostname-vs-Path Split & Rotating-Mirror Escalation | `ml/features.py`, `ml/train_url.py`, `reports.py`, `ai_verifier.py`, `RiskCard.jsx` | `test_url_calibration.py`, `test_ml.py` | — | Verified |
| **NFR-01** | End-to-end scoring & analytics latency `< 3.0s` on free tier | FastAPI lifespan ML warm-up, stateless `/quick-scan`, `<= 3` query analytics | `test_nfr01_endpoint_latency_under_3_seconds` | — | Verified |
| **NFR-02** | Strict JWT RBAC (`401`/`403`) + `CORS_ORIGINS` & `chrome-extension://*` CORS | `backend/app/core/security.py`, `main.py`, `ProtectedRoute.jsx` | `test_api.py`, `test_qa_suite.py`, `test_admin_and_extension.py` | `E2E-03` | Verified |
| **NFR-03** | Graceful fault isolation (WHOIS/DNS/Gemini/CT/Feed/SSRF fallbacks) | `whois_service.py`, `url_intel.py`, `threat_intel.py`, `ai_verifier.py`, `qr_decoder.py` | `test_whois.py`, `test_url_intel.py`, `test_ai_verifier.py`, `test_layer3_intel.py`, `test_url_calibration.py` | — | Verified |
