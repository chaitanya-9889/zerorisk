# ZeroRisk — Project Context & Agent Rules

## 1. Project Overview
ZeroRisk is a solo-built, full-stack explainable phishing and scam detection platform consisting of a React web portal, a FastAPI backend, a **3-Layer Confidence-Gated ML/Gemini/Threat-Intel Scoring Engine** (XGBoost TreeSHAP + `publicsuffixlist` domain calibration + TF-IDF text ML, Google Gemini text & Vision with `zxing-cpp` QR decoding, and Layer 3 OpenPhish/Phishunt threat feeds + `crt.sh` CT fallback + rotating-mirror detection), and a Chrome Manifest V3 extension with right-click scanning, Live DOM Security Audit, and Visual Brand Check.

## 2. Repository Structure
- `backend/` — FastAPI app (`app/main.py`, `app/routers/`, `app/services/`, `app/models/`), production deps (`requirements.txt`), dev/test deps (`requirements-dev.txt`), Python virtual environment (`backend/.venv`), secrets (`backend/.env`).
- `frontend/` — Vite + React + Tailwind CSS (`@tailwindcss/vite`) + Recharts + Lucide React + Axios + `vercel.json` SPA rewrites.
- `ml/` — Training scripts (`train_url.py`, `train_text.py`), PSL feature extraction (`features.py`), saved lightweight joblib models (`ml/models/`), and gitignored datasets in `ml/data/`:
  - `india_spam_sms.csv`
  - `phishing_legit_dataset_KD_10000.csv`
  - `PhiUSIIL_Phishing_URL_Dataset.csv`
- `extension/` — Chrome Manifest V3 extension (`manifest.json`, `background.js`, `content_overlay.js`, popup UI).
- `docs/` — Project documentation, Mermaid architecture diagrams, SCM/SQA records, and BACSE204 QA test suite docs.
- `render.yaml` — Render Free Web Service deployment blueprint.

## 3. Tech Stack & Hosting Targets (All Free-Tier)
- **OS / Shell:** Windows (PowerShell).
- **Backend:** Python 3.11+, FastAPI, Uvicorn, SQLAlchemy, psycopg2-binary, Pydantic, `python-whois`, `publicsuffixlist`, `zxing-cpp`, `pillow`, `python-multipart`, `httpx` (`pytest` & `selenium` isolated in `requirements-dev.txt`).
- **ML:** Scikit-learn, XGBoost, Joblib (fast, lightweight models loaded once at startup — no heavy GPU dependencies).
- **Database:** PostgreSQL on Neon (`DATABASE_URL` in `backend/.env`).
- **Frontend:** React (Vite), Tailwind CSS, Recharts, Lucide React, Axios.
- **Deployment Targets:** Vercel (frontend), Render free tier (backend), Neon (PostgreSQL), Chrome Load Unpacked (extension).

## 4. Core Features & Strict Domain Rules
1. **Multi-Channel & Multimodal Submission:** Users can submit URLs, SMS texts, email bodies, or screenshots/QR codes (`POST /reports/submit`, `/submit-image`, and stateless extension `/quick-scan`) for explainable 3-layer analysis.
2. **Explainable Risk Scoring & Universal Calibration:** Return a 0–100 risk score plus top human-readable features driving the verdict (URL lexical/TreeSHAP + PSL multi-part TLD parsing + domain-age/suspicious-TLD calibration + rotating-mirror detection for URLs; TF-IDF + linear weights for SMS/email; local `zxing-cpp` QR + Gemini Vision for images; OpenPhish/Phishunt, `crt.sh` CT fallback, and read-only Chrome DOM signals for Layer 3). Never rely on hardcoded website allowlists.
3. **Resilient WHOIS & Domain-Age Lookup:** Enforce a strict 3-second timeout, cache all lookups in PostgreSQL (`whois_data`), and fall back gracefully to `"WHOIS Unavailable / Privacy Protected"` (treat as a signal, never throw a 500 error).
4. **Report Lifecycle (Strict 5-State Machine):**
   `Submitted` -> `Auto-scored` -> `Under Review` -> `Confirmed` | `False Positive`
   Analysts can inspect flagged reports, transition states, override verdicts, and save audit notes (`review_logs`).
5. **Role-Based Access Control (JWT):** Roles are `User`, `Analyst`, and `Admin`. Strictly protect analyst and admin endpoints (return 403 for unauthorized roles).
6. **Community Reporting Feed:** Public, searchable feed showing `Confirmed` scams.
7. **Admin Analytics Dashboard:** Recharts visualizations tracking submission volumes, detection accuracy, false-positive rates, and trending attack vectors.
8. **Thin Browser Extension (Manifest V3):** Reads active tab URL via `tabs.query`, calls the FastAPI backend, shows the risk score + top reasons in the popup, and supports one-click reporting. Do NOT run ML inside the extension.

## 5. Core Database Tables (PostgreSQL)
- `users`
- `reports`
- `risk_features`
- `whois_data`
- `review_logs`

## 6. Mandatory Operating Rules for Antigravity
- **Explore & Plan First:** For any non-trivial feature, inspect relevant files and present a concise step-by-step plan before editing code. Wait for approval if creating multiple files or changing schemas.
- **Windows & Venv Discipline:** Always use Windows PowerShell syntax. Always run Python/pip/pytest using `backend\.venv\Scripts\python.exe` (never global Python).
- **Secrets & Git Safety:** NEVER print, log, or commit `backend/.env` or `DATABASE_URL`. Keep `.env`, `.venv/`, `node_modules/`, and `ml/data/*.csv` ignored in `.gitignore`. Never force-push to `main`.
- **Naming Conventions:** Lowercase with underscores for Python files/folders; PascalCase for React components; ALL CAPS for `.env` keys; lowercase for Git branches (`main`, `dev`, `feat/...`).
- **Verify Before Claiming Done:** After backend edits, run `pytest` (using `FastAPI TestClient` where applicable). After frontend edits, verify there are no build or lint errors.
- **Keep Scope Focused:** Do not add out-of-scope features (no Gmail/inbox syncing, no headless browser sandboxing, no mobile apps, no paid APIs).
