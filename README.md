# 🛡️ PromptShield — AI Security Platform

**Secure Every Prompt. Protect Every Interaction.**

PromptShield is a modular AI cybersecurity SaaS platform that protects AI applications against prompt injection, jailbreaks, system prompt extraction, PII leakage, and API key/secret exposure.

## Architecture

- **Core Detection Engine** (`security_engine.py`, `output_scanner.py`):
  - Prompt Injection Detector (instruction overrides, delimiter/role spoofing, safety bypasses)
  - Jailbreak Detector (persona/mode bypasses, hypothetical/unrestricted framing)
  - System Prompt Extraction Detector (direct & indirect context-leakage probes)
  - Contextual Heuristics (Base64/encoding cues, zero-width Unicode obfuscation, control-plane proximity)
  - PII Detector (optional Microsoft Presidio + Regex & Luhn validation)
  - API Key & Secret Detector (provider signatures + Shannon entropy validation)
  - Risk Scoring (`0–29 ALLOW`, `30–59 WARN`, `60–100 BLOCK`) & Output DLP Redactor
- **FastAPI Backend** (`backend/`):
  - Exposes `/api/health`, `/api/engine/status`, `/api/scan`, `/api/output/scan`, `/api/stats`, `/api/logs`, and `/api/playground/run`.
  - Supports **Supabase PostgreSQL + JWT Auth** when configured, with automatic fallback to local JSON storage (`data/security_logs.json`).
- **React SaaS Frontend** (`frontend/`):
  - Built with React, Vite, TypeScript, Tailwind CSS, Framer Motion, Lucide icons, and Recharts.
  - Views: Overview Dashboard, Prompt Scanner (+ Output DLP), Attack Playground, Threat Intelligence, Security Logs (search, filter, paginate, CSV export), and Settings.
- **Legacy Prototype** (`app.py`):
  - Original Streamlit dashboard preserved for reference.

## Local Development

### 1. Start the FastAPI Backend
```bash
pip install -r backend/requirements.txt
uvicorn backend.main:app --reload --port 8000
```

### 2. Start the React Frontend
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173`. Vite proxies `/api/*` requests to `http://127.0.0.1:8000`.

### 3. Run Automated Tests
```bash
pytest -v
cd frontend && npm run build
```

## Cloud Deployment (GitHub + Vercel + Render + Supabase)

1. **Supabase**:
   - Create a project and run `supabase/schema.sql` in the SQL Editor.
   - Copy Project URL, `anon` key, and `service_role` key.
2. **Render (Backend)**:
   - Connect your GitHub repo; Render detects `render.yaml`.
   - Set `CORS_ORIGINS` (your Vercel URL), `SUPABASE_URL`, `SUPABASE_ANON_KEY`, and `SUPABASE_SERVICE_ROLE_KEY`.
3. **Vercel (Frontend)**:
   - Import the GitHub repo with Root Directory set to `frontend`.
   - Set `VITE_API_BASE_URL` to your Render service URL, plus `VITE_SUPABASE_URL` and `VITE_SUPABASE_ANON_KEY` (never `service_role`).

## Known Limitations

- Regex and heuristic rules mitigate common attack vectors but **do not prevent all prompt injection attacks** (such as novel paraphrasing, multi-turn semantic manipulation, or complex encodings).
