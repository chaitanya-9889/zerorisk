# ZeroRisk — Package, Component & Deployment Architecture

This document captures the static package structure, runtime component interactions, and $0 free-tier deployment topology for **ZeroRisk**. All diagrams use standard GitHub-renderable Mermaid `flowchart` and `subgraph` syntax.

---

## 1. Package Diagram

```mermaid
flowchart TB
    subgraph Repo["zerorisk Monorepo"]
        subgraph FE["frontend/src (React + Vite + Tailwind v4)"]
            FE_API["api/client.js (Axios + JWT Interceptor)"]
            FE_CTX["context/AuthContext.jsx"]
            FE_COMP["components/ (Navbar, ProtectedRoute, RiskCard)"]
            FE_PAGES["pages/ (Login, Register, Scan, MyReports, AnalystQueue, CommunityFeed)"]
        end

        subgraph BE["backend/app (FastAPI + SQLAlchemy)"]
            BE_CORE["core/security.py (JWT + bcrypt + RBAC)"]
            BE_MODELS["models/ (User, Report, RiskFeature, WhoisData, ReviewLog, Enums)"]
            BE_SCHEMAS["schemas/ (auth, reports, whois, admin)"]
            BE_ROUTERS["routers/ (auth, reports, whois, analyst, admin)"]
            BE_SERVICES["services/ (ai_verifier, qr_decoder, url_intel, whois_service, clustering, lifecycle)"]
            BE_TESTS["tests/ (test_database, test_ml, test_whois, test_ai_verifier, test_url_intel, test_image_scan, test_clustering_and_feed, test_api)"]
        end

        subgraph ML["ml/ (Explainable ML Engine)"]
            ML_FEAT["features.py & text_features.py"]
            ML_PRED["predictor.py (TreeSHAP URL + TF-IDF Text)"]
            ML_TRAIN["train_url.py & train_text.py"]
            ML_MODELS["models/ (url_model.joblib, text_model.joblib)"]
        end

        subgraph EXT["extension/ (Planned Chrome Manifest V3)"]
            EXT_MAN["manifest.json & popup UI (Thin Client)"]
        end

        subgraph DOCS["docs/"]
            DOCS_MD["project-plan.md, system-design.md, oo-architecture.md, behavioral-ui-design.md, architecture-deployment.md"]
        end
    end

    FE_PAGES --> FE_COMP
    FE_PAGES --> FE_CTX
    FE_CTX --> FE_API
    FE_API -->|"HTTPS JSON & Multipart"| BE_ROUTERS
    EXT_MAN -->|"chrome-extension://* CORS"| BE_ROUTERS

    BE_ROUTERS --> BE_CORE
    BE_ROUTERS --> BE_SCHEMAS
    BE_ROUTERS --> BE_SERVICES
    BE_ROUTERS --> ML_PRED
    BE_SERVICES --> BE_MODELS
    BE_SERVICES --> BE_SCHEMAS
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
        MV3["Chrome Extension MV3 (Planned Thin Client)"]
    end

    subgraph API["FastAPI REST Layer"]
        R_AUTH["Auth Router (/auth/*)"]
        R_REPORTS["Reports Router (/reports/submit, /submit-image, /my, /feed, /{id})"]
        R_WHOIS["WHOIS Router (/whois/{domain})"]
        R_ANALYST["Analyst Router (/analyst/queue, /reports/{id}/status)"]
        R_ADMIN["Admin Router (/admin/analytics)"]
    end

    subgraph Services["Domain & Intelligence Services"]
        S_ML["MLPredictor (XGBoost URL + TF-IDF Text)"]
        S_AI["AIVerifier (Gemini Text & Vision REST Client)"]
        S_QR["QRDecoder (zxing-cpp + Pillow Local Decoder)"]
        S_URL["URLIntel (HEAD Redirect Tracer, SSRF Guard, Punycode/Lookalike)"]
        S_WHOIS["WhoisService (3s Timeout + 7-Day Cache)"]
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
    end

    SPA --> R_AUTH
    SPA --> R_REPORTS
    SPA --> R_ANALYST
    SPA --> R_ADMIN
    MV3 --> R_REPORTS
    MV3 --> R_WHOIS

    R_AUTH --> DB_U
    R_REPORTS --> S_ML
    R_REPORTS --> S_AI
    R_REPORTS --> S_QR
    R_REPORTS --> S_URL
    R_REPORTS --> S_WHOIS
    R_REPORTS --> S_WAVE
    R_REPORTS --> S_LIFE

    R_WHOIS --> S_WHOIS
    R_ANALYST --> S_WAVE
    R_ANALYST --> S_LIFE
    R_ADMIN --> DB_R

    S_AI --> EXT_GEM
    S_WHOIS --> EXT_WHO
    S_URL --> EXT_WEB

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
        CHROME_EXT["Planned Chrome MV3 Extension (Load Unpacked)"]
    end

    subgraph EdgeTier["Vercel Hobby CDN ($0)"]
        VERCEL["Static React + Vite Build (Tailwind v4, Recharts, Axios)"]
    end

    subgraph AppTier["Render Free Web Service (512 MB RAM, $0)"]
        UVICORN["FastAPI + Uvicorn Process"]
        LOCAL_ML["In-Memory Models (url_model.joblib + text_model.joblib)"]
        LOCAL_QR["Local QR Engine (zxing-cpp + Pillow, 5 MB Upload Cap)"]
        LOCAL_INTEL["Pure-Python URL Intel & Wave Clustering"]
        UVICORN --- LOCAL_ML
        UVICORN --- LOCAL_QR
        UVICORN --- LOCAL_INTEL
    end

    subgraph DbTier["Neon Serverless PostgreSQL ($0)"]
        NEON[("Neon ap-southeast-1 (Auto-Wake, 5 Core Tables)")]
    end

    subgraph ExternalTier["External Free-Tier APIs & Network"]
        GEMINI["Google Gemini Free API (6s Text / 10s Vision Timeout)"]
        WHOIS_SRV["Public WHOIS Servers (3s Timeout + 7-Day Neon Cache)"]
        TARGETS["Destination URLs (HEAD-Only, Max 5 Hops, Private-IP SSRF Block)"]
    end

    BROWSER -->|"HTTPS"| VERCEL
    VERCEL -->|"REST JSON & Multipart (CORS)"| UVICORN
    CHROME_EXT -->|"chrome-extension://* CORS"| UVICORN

    UVICORN -->|"SQLAlchemy + psycopg2 (pool_pre_ping)"| NEON
    UVICORN -->|"httpx REST (x-goog-api-key)"| GEMINI
    UVICORN -->|"python-whois (ThreadPool 3s Cap)"| WHOIS_SRV
    UVICORN -->|"httpx HEAD-Only (1.5s/hop, 3.5s Budget)"| TARGETS
```

### Free-Tier Resource & Latency Budget

| Component | Hosting / Runtime | Memory / Storage Budget | Timeout / Guardrail |
| :--- | :--- | :--- | :--- |
| **Frontend SPA** | Vercel Hobby CDN | Static bundle (~382 kB JS) | Axios 15s default (25s for `/submit-image`) |
| **Backend + ML + QR** | Render Free Web Service | 512 MB RAM max (`joblib` + `zxing-cpp`) | 5 MB chunked image upload cap; zero raw image storage |
| **Database** | Neon PostgreSQL (`ap-southeast-1`) | 500 MB free storage | `pool_pre_ping=True`; concise <= 1000-char image summaries |
| **WHOIS Lookup** | `python-whois` + Neon cache | 7-day DB TTL (`whois_data`) | Strict 3.0s executor timeout; safe fallback status |
| **Redirect Tracer** | `httpx` (`HEAD` only) | Pure Python stdlib + `httpx` | SSRF IP/scheme check per hop; max 5 hops; 1.5s/hop; 3.5s total |
| **Layer 2 Gemini** | Gemini Free REST API | Stateless `httpx` JSON | 6.0s text timeout (silent fallback); 10.0s image timeout (clean 503) |
