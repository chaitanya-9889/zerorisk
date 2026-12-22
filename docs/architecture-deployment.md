# ZeroRisk — Package, Component & Deployment Architecture

This document captures the static package structure, runtime component interactions, and $0 free-tier deployment topology for **ZeroRisk**. All diagrams use standard GitHub-renderable Mermaid `flowchart` and `subgraph` syntax.

---

## 1. Package Diagram

```mermaid
flowchart TB
    subgraph Repo["zerorisk Monorepo (render.yaml at Root)"]
        subgraph FE["frontend/src (React + Vite + Tailwind v4 + vercel.json)"]
            FE_API["api/client.js (Axios + VITE_API_BASE_URL + JWT Interceptor)"]
            FE_CTX["context/AuthContext.jsx"]
            FE_COMP["components/ (Navbar, ProtectedRoute, RiskCard)"]
            FE_PAGES["pages/ (Login, Register, Scan, MyReports, AnalystQueue, CommunityFeed, AdminAnalytics)"]
        end

        subgraph BE["backend/app (FastAPI + SQLAlchemy)"]
            BE_CORE["core/security.py (JWT + bcrypt + RBAC)"]
            BE_MODELS["models/ (User, Report, RiskFeature, WhoisData, ReviewLog, Enums)"]
            BE_SCHEMAS["schemas/ (auth, reports, whois, admin)"]
            BE_ROUTERS["routers/ (auth, reports, whois, analyst, admin)"]
            BE_SERVICES["services/ (ai_verifier, qr_decoder, url_intel, threat_intel, whois_service, clustering, lifecycle)"]
            BE_TESTS["tests/ (test_database, test_ml, test_whois, test_ai_verifier, test_url_intel, test_image_scan, test_clustering_and_feed, test_admin_and_extension, test_layer3_intel, test_url_calibration, test_qa_suite, test_e2e_selenium, test_api)"]
        end

        subgraph ML["ml/ (Explainable ML & Calibration)"]
            ML_FEAT["features.py (PublicSuffixList + Host/Path Keywords + TLDs) & text_features.py"]
            ML_PRED["predictor.py (TreeSHAP URL + TF-IDF Text)"]
            ML_TRAIN["train_url.py & train_text.py"]
            ML_MODELS["models/ (url_model.joblib, text_model.joblib)"]
        end

        subgraph EXT["extension/ (Chrome Manifest V3 Shield)"]
            EXT_MAN["manifest.json, background.js, content_overlay.js, popup DOM Audit & Visual Check"]
        end

        subgraph DOCS["docs/"]
            DOCS_MD["project-plan.md, system-design.md, oo-architecture.md, behavioral-ui-design.md, architecture-deployment.md, scm-sqa.md, testing-qa.md"]
        end
    end

    FE_PAGES --> FE_COMP
    FE_PAGES --> FE_CTX
    FE_CTX --> FE_API
    FE_API -->|"HTTPS JSON & Multipart (CORS_ORIGINS)"| BE_ROUTERS
    EXT_MAN -->|"chrome-extension://* CORS"| BE_ROUTERS

    BE_ROUTERS --> BE_CORE
    BE_ROUTERS --> BE_SCHEMAS
    BE_ROUTERS --> BE_SERVICES
    BE_ROUTERS --> ML_PRED
    BE_ROUTERS --> ML_FEAT
    BE_SERVICES --> BE_MODELS
    BE_SERVICES --> BE_SCHEMAS
    BE_SERVICES --> ML_FEAT
    BE_CORE --> BE_MODELS

    ML_PRED --> ML_FEAT
    ML_PRED --> ML_MODELS
    ML_TRAIN --> ML_FEAT
    ML_TRAIN --> ML_MODELS
```

---

## 2. Component Diagram

```mermaid
flowchart LR
    subgraph Clients["Client Applications"]
        SPA["React Web Portal (Vercel SPA)"]
        MV3["Chrome Extension MV3 (Popup, Right-Click Shield, Live DOM Audit, Visual Check)"]
    end

    subgraph API["FastAPI REST Layer"]
        R_AUTH["Auth Router (/auth/*)"]
        R_REPORTS["Reports Router (/reports/submit, /quick-scan, /submit-image, /my, /feed, /{id})"]
        R_WHOIS["WHOIS Router (/whois/{domain})"]
        R_ANALYST["Analyst Router (/analyst/queue, /reports/{id}/status)"]
        R_ADMIN["Admin Router (/admin/analytics)"]
    end

    subgraph Services["3-Layer Intelligence & Lifecycle Services"]
        S_ML["Layer 1: MLPredictor + PSL & Domain-Age Calibration"]
        S_URL["Layer 1: URLIntel (HTTPS-First Schemeless Probe, HEAD Redirects, SSRF Guard, Spoofing)"]
        S_WHOIS["Layer 1: WhoisService (3s Timeout + 7-Day Cache)"]
        S_AI["Layer 2: AIVerifier (Gemini Text & Vision + Bidirectional Escalation)"]
        S_QR["Layer 2: QRDecoder (zxing-cpp + Pillow Local Decoder)"]
        S_THREAT["Layer 3: ThreatIntel (OpenPhish/Phishunt 6h Cache, crt.sh 24h CT Cache, Mirror & DOM Audit)"]
        S_WAVE["WaveClustering (Domain, UPI/Phone & Text Similarity)"]
        S_LIFE["LifecycleService (5-State Machine + Audit Logger)"]
    end

    subgraph Data["Persistence Layer (SQLAlchemy ORM)"]
        DB_U[("users")]
        DB_R[("reports")]
        DB_F[("risk_features")]
        DB_W[("whois_data")]
        DB_L[("review_logs")]
    end

    subgraph External["External Dependencies"]
        EXT_GEM["Google Gemini REST API"]
        EXT_WHO["Public WHOIS Registries"]
        EXT_WEB["Target Redirect Hosts (SSRF-Guarded HEAD Only)"]
        EXT_FEEDS["OpenPhish & Phishunt Feeds"]
        EXT_CT["crt.sh Certificate Transparency API"]
    end

    SPA --> R_AUTH
    SPA --> R_REPORTS
    SPA --> R_ANALYST
    SPA --> R_ADMIN
    MV3 --> R_REPORTS
    MV3 --> R_WHOIS

    R_AUTH --> DB_U
    R_REPORTS --> S_ML
    R_REPORTS --> S_URL
    R_REPORTS --> S_WHOIS
    R_REPORTS --> S_AI
    R_REPORTS --> S_QR
    R_REPORTS --> S_THREAT
    R_REPORTS --> S_WAVE
    R_REPORTS --> S_LIFE

    R_WHOIS --> S_WHOIS
    R_ANALYST --> S_WAVE
    R_ANALYST --> S_LIFE
    R_ADMIN --> DB_R
    R_ADMIN --> DB_F
    R_ADMIN --> S_WAVE

    S_AI --> EXT_GEM
    S_WHOIS --> EXT_WHO
    S_URL --> EXT_WEB
    S_THREAT --> EXT_FEEDS
    S_THREAT --> EXT_CT

    S_WHOIS --> DB_W
    S_LIFE --> DB_R
    S_LIFE --> DB_F
    S_LIFE --> DB_L
    S_WAVE --> DB_R
    S_WAVE --> DB_F
```

---

## 3. Free-Tier Deployment Architecture

```mermaid
flowchart TB
    subgraph ClientTier["End-User Browser"]
        BROWSER["User / Analyst / Admin Browser"]
        CHROME_EXT["Chrome MV3 Extension (DOM Audit & captureVisibleTab Visual Check)"]
    end

    subgraph EdgeTier["Vercel Hobby CDN ($0)"]
        VERCEL["Static React + Vite Build (vercel.json SPA Rewrites, VITE_API_BASE_URL)"]
    end

    subgraph AppTier["Render Free Web Service (512 MB RAM, render.yaml, $0)"]
        UVICORN["FastAPI + Uvicorn Process (CORS_ORIGINS + chrome-extension://*)"]
        LOCAL_ML["In-Memory Models (url_model.joblib + text_model.joblib + PublicSuffixList)"]
        LOCAL_QR["Local QR Engine (zxing-cpp + Pillow, 5 MB Upload Cap)"]
        LOCAL_INTEL["URL Intel, Wave Clustering & Layer 3 In-Memory Feed/CT Caches"]
        UVICORN --- LOCAL_ML
        UVICORN --- LOCAL_QR
        UVICORN --- LOCAL_INTEL
    end

    subgraph DbTier["Neon Serverless PostgreSQL ($0)"]
        NEON[("Neon ap-southeast-1 (Auto-Wake, 5 Core Tables)")]
    end

    subgraph ExternalTier["External Free-Tier APIs & Threat Feeds"]
        GEMINI["Google Gemini Free API (6s Text / 10s Vision Timeout)"]
        WHOIS_SRV["Public WHOIS Servers (3s Timeout + 7-Day Neon Cache)"]
        FEEDS["openphish.com & phishunt.io Feeds (6h In-Memory TTL, 2.5s Timeout)"]
        CRT_SH["crt.sh CT Logs (24h LRU Cache, 2.5s Timeout, Gated Fallback)"]
        TARGETS["Destination URLs (HEAD-Only, Max 5 Hops, Private-IP SSRF Block)"]
    end

    BROWSER -->|"HTTPS"| VERCEL
    VERCEL -->|"REST JSON & Multipart (CORS_ORIGINS)"| UVICORN
    CHROME_EXT -->|"chrome-extension://* CORS"| UVICORN

    UVICORN -->|"SQLAlchemy + psycopg2 (pool_pre_ping)"| NEON
    UVICORN -->|"httpx REST (x-goog-api-key)"| GEMINI
    UVICORN -->|"python-whois (ThreadPool 3s Cap)"| WHOIS_SRV
    UVICORN -->|"httpx GET (10k lines/feed cap)"| FEEDS
    UVICORN -->|"httpx GET JSON (WHOIS Missing/Borderline)"| CRT_SH
    UVICORN -->|"httpx HEAD-Only (1.5s/hop, 3.5s Budget)"| TARGETS
```

### Free-Tier Resource & Latency Budget

| Component | Hosting / Runtime | Memory / Storage Budget | Timeout / Guardrail |
| :--- | :--- | :--- | :--- |
| **Frontend SPA** | Vercel Hobby CDN | Static bundle (~897 kB raw / ~258 kB gzip JS); `vercel.json` SPA rewrites | Axios 15s default (25s for `/submit-image`) |
| **Backend + ML + QR** | Render Free Web Service (`render.yaml`) | 512 MB RAM max (`joblib` + `PublicSuffixList` + `zxing-cpp`; dev deps isolated in `requirements-dev.txt`) | 5 MB chunked image upload cap; zero raw image storage |
| **Database** | Neon PostgreSQL (`ap-southeast-1`) | 500 MB free storage | `pool_pre_ping=True`; concise `<= 1000`-char image summaries |
| **WHOIS Lookup** | `python-whois` + Neon cache | 7-day DB TTL (`whois_data`) | Strict 3.0s executor timeout; safe fallback + age calibration |
| **Redirect Tracer** | `httpx` (`HEAD` only) | Pure Python stdlib + `httpx` | SSRF IP/scheme check per hop; HTTPS-first schemeless probe; max 5 hops; 1.5s/hop; 3.5s total |
| **Layer 2 Gemini** | Gemini Free REST API | Stateless `httpx` JSON | 6.0s text timeout (bidirectional contradiction/suspicion escalation, silent fallback); 10.0s image timeout (clean 503) |
| **Layer 3 Threat Feeds** | OpenPhish & Phishunt (`httpx` GET) | 6-hour in-memory TTL sets; max 10,000 parsed lines per feed | 2.5s timeout; 5-minute outage backoff; shared-host domain guard |
| **Layer 3 `crt.sh` CT** | `crt.sh` JSON API (`httpx` GET) | 24-hour LRU `OrderedDict`; max 500 cached domains | 2.5s timeout; gated strictly on unavailable WHOIS or borderline missing age |
