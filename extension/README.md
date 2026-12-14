# ZeroRisk Shield — Chrome Manifest V3 Extension

Lightweight Chrome Manifest V3 browser extension for ZeroRisk. Runs zero ML locally and delegates scoring, WHOIS lookups, redirect unwrapping, and Gemini semantic checks to the FastAPI backend.

## Load Unpacked in Chrome

1. Start the ZeroRisk FastAPI backend (`uvicorn app.main:app --reload` in `backend/`) and optionally the React portal (`npm --prefix frontend run dev`).
2. Open Chrome and navigate to `chrome://extensions`.
3. Enable **Developer mode** (top-right toggle).
4. Click **Load unpacked** and select this `extension/` folder (`zerorisk/extension`).
5. Pin **ZeroRisk Shield** to your toolbar and sign in using your ZeroRisk account.

## Features

- **Active Tab Scan:** Click the extension icon on any website and click **Scan Active Tab** (`POST /reports/quick-scan`, stateless — does not clutter Neon storage).
- **Right-Click "Scan with ZeroRisk" Shield:** Right-click any hyperlink (`Scan Link with ZeroRisk`) or highlighted message on WhatsApp Web / Gmail (`Scan Highlighted Text with ZeroRisk`) to open a Shadow DOM floating Risk Card right on the tab.
- **One-Click Threat Reporting:** Click **Report Threat to ZeroRisk** (`POST /reports/submit`) from either the popup or floating overlay to save a report into Neon for Analyst Review Queue triage.

## Switching to Production (Render + Vercel)

1. Click the **⚙ Settings** button inside the extension popup.
2. Update **FastAPI Backend URL** to your Render service URL (e.g., `https://zerorisk-api.onrender.com`) and **Web Portal URL** to your Vercel deployment URL.
3. Click **Save Settings**.
