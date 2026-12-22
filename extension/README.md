# ZeroRisk Shield — Chrome Manifest V3 Extension

Lightweight Chrome Manifest V3 browser extension for ZeroRisk. Runs zero ML locally and delegates scoring, WHOIS/CT lookups, threat-feed checks, redirect unwrapping, DOM audit evaluation, and Gemini semantic/vision analysis to the FastAPI backend.

## Load Unpacked in Chrome

1. Start the ZeroRisk FastAPI backend (`uvicorn app.main:app --app-dir backend --reload` from repo root, or `uvicorn app.main:app --reload` inside `backend/`) and optionally the React portal (`npm --prefix frontend run dev`).
2. Open Chrome and navigate to `chrome://extensions`.
3. Enable **Developer mode** (top-right toggle).
4. Click **Load unpacked** and select this `extension/` folder (`zerorisk/extension`).
5. Pin **ZeroRisk Shield** to your toolbar and sign in using your ZeroRisk account.

## Features

- **Active Tab Scan & Live DOM Security Audit:** Click **Scan Active Tab** on any standard web page to run a stateless `POST /reports/quick-scan` check (does not clutter Neon storage) paired with a read-only DOM audit detecting cross-domain password forms, hidden prompt-injection text, hidden cross-origin iframes, and blocked clipboard/context-menu handlers.
- **Visual Brand Check (Gemini Vision):** Click **Visual Brand Check (Gemini Vision)** to capture the visible tab on demand via `chrome.tabs.captureVisibleTab` (covered by `activeTab`, no extra permissions) and submit it to `POST /reports/submit-image` for visual brand-spoofing analysis.
- **Right-Click "Scan with ZeroRisk" Shield:** Right-click any hyperlink (`Scan Link with ZeroRisk`) or highlighted message on WhatsApp Web / Gmail (`Scan Highlighted Text with ZeroRisk`) to open a Shadow DOM floating Risk Card right on the tab.
- **One-Click Threat Reporting:** Click **Report Threat to ZeroRisk** (`POST /reports/submit`) from either the popup or floating overlay to save a report into Neon for Analyst Review Queue triage.

## Switching to Production (Render + Vercel)

1. Click the **⚙ Server Settings** button inside the extension popup.
2. Update **FastAPI Backend URL** to your live Render service URL (e.g., `https://zerorisk-api.onrender.com`) and **Web Portal URL** to your live Vercel deployment URL (e.g., `https://zerorisk.vercel.app`).
3. Click **Save Settings** (`chrome-extension://*` origins are pre-authorized by the backend CORS policy).
