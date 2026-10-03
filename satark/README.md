# SATARK

SATARK is a local-first digital and financial safety app. It analyzes user-submitted messages, screenshots, documents and URLs for explainable warning patterns, then suggests calm verification steps. It does not provide investment advice or identify a sender as fraudulent.

## Run on Windows

1. Install Python 3.10 or later.
2. Extract the source ZIP and open the inner `satark` folder in VS Code.
3. Open a PowerShell terminal at the folder containing `run.ps1` and run:

   ```powershell
   .\run.ps1
   ```

4. Open http://127.0.0.1:8000. The terminal must stay open while SATARK is running; press Ctrl+C there to stop it.

The first run creates `backend/.venv` and installs `backend/requirements.txt`. The first screenshot OCR request initializes RapidOCR and may need internet access to download its model. The run script detects an existing SATARK server on the port and tells you how to reuse or stop it.

## What works

- Text and social-post analysis, structured warning signals, independent verification guidance and sensitive-value redaction.
- URL structure analysis without contacting the destination or claiming a reputation lookup.
- PNG/JPG/WEBP screenshot OCR with preview, drag/drop, clipboard paste and mobile camera picker support.
- Text-based PDF and TXT extraction; scanned PDF OCR and DOCX are not supported.
- Browser-native voice recognition and speech playback when supported, with a typed-text fallback.
- Searchable synthetic incident case studies, learning lessons and quizzes, device-local lesson progress, UPI and financial safety guidance, opt-in history, feedback and saved-data statistics.
- Eleven language choices, automatic script-based language detection, translated navigation and localized short risk summaries. Some detailed explanatory and educational copy remains English.

All analysis uses a deterministic local rule engine. No LLM or external URL reputation provider is configured. If a remote provider is later added, it must be explicitly enabled, server-side, validated against the rule output and clearly disclosed before user content is sent.

## Architecture

```text
Browser app (HTML/CSS/JavaScript, same-origin by default)
    ├── text, image, URL and voice flows
    ├── navigation labels and language selector
    └── browser-local accessibility settings and lesson progress
FastAPI backend
    ├── validated APIs, security headers, CORS and rate limit
    ├── deterministic risk rules, language detection and redaction
    ├── RapidOCR and PDF/TXT extraction
    ├── synthetic educational incident and lesson API
    └── opt-in metadata history and feedback in SQLite or PostgreSQL
```

Run API docs at `/docs`, OpenAPI JSON at `/openapi.json`, health at `/health`, and the legacy-compatible health route at `/api/health`.

## Persistence and privacy

Analysis history is **off by default**. When the user opts in, SATARK stores only timestamp, source category, risk level and rule signal identifiers; submitted message text, screenshots, extracted text and URLs are not stored. Users can delete one entry or clear all entries. Feedback stores only a yes/no vote and an optional metadata-row reference. Feedback does not automatically train a model. Lesson completion is stored in this browser's local storage; there is no account or cross-device sync.

The analyzer redacts common OTP/PIN/password patterns and private URL query values from the returned text. Never enter credentials. Browser speech recognition may use the browser vendor's speech service; SATARK's local analysis provider sends no text to an external AI provider.

## Development configuration

Copy `backend/.env.example` to `backend/.env` to customize server settings. `.env` is ignored by Git. Blank `DATABASE_URL` uses SQLite at `backend/satark.sqlite3`. To use PostgreSQL, set a PostgreSQL URL and install the optional driver:

```powershell
& .\backend\.venv\Scripts\python.exe -m pip install -r .\backend\requirements-postgres.txt
```

`SATARK_API_BASE_URL` is blank for the included same-origin app. For a separate HTTPS frontend, configure that value and set `SATARK_ALLOWED_ORIGINS` to the exact frontend origin. No API key is needed for local rules. Remote LLM, external reputation checks and real complaint submission are not configured.

## Database and deployment

The local SQLite schema is created at startup. Production containers install PostgreSQL support and use `DATABASE_URL`; incident case studies and lessons are version-controlled, clearly labeled educational examples. Build locally from the project root with:

```powershell
docker build -t satark:local .
docker run --rm -p 8000:8000 -e SATARK_API_HOST=0.0.0.0 satark:local
```

For Render/Railway/Fly or another Docker host, configure PostgreSQL, `DATABASE_URL`, `SATARK_ALLOWED_ORIGINS`, and the platform port; use `/health` for the health check. No live deployment was performed. See [`DEPLOYMENT.md`](DEPLOYMENT.md) for the checklist and hosted configuration details.

## API summary

- `GET /health`, `GET /api/health`
- `POST /api/analyze/text`, `/api/analyze/image`, `/api/analyze/document`, `/api/analyze/url`, `/api/analyze/voice`
- `POST /api/voice/respond`, `/api/claims/extract`, `/api/verify/claim`, `/api/verify/url`, `/api/feedback`
- `GET /api/incidents`, `/api/incidents/{id}`, `/api/learning`, `/api/learning/{id}`
- `GET /api/history`, `/api/history/{id}`, `DELETE /api/history`, `DELETE /api/history/{id}`, `GET /api/stats`
- `GET /api/simulator/scenarios`, `POST /api/simulator/answer`, `GET /api/grievance/options`, `GET /api/demo/examples`

All URL results are local string analysis only. Checks do not establish authenticity, identity, registration, legal status or fraud.

## Tests

With dependencies installed:

```powershell
& .\backend\.venv\Scripts\python.exe -m unittest discover -s .\backend\tests -v
```

Tests cover upload validation, risk rules, language detection, sensitive redaction, incident search, opt-in persistence, history deletion, feedback and actual database statistics.

## Limitations

- Deterministic phrase matching can miss context and produce false alarms. It is not a calibrated fraud classifier; confidence is reported as unavailable.
- Most multilingual support is limited to script detection, a small set of high-risk phrase patterns, navigation labels and localized summaries. Full professional translation of all pages is not included.
- URL checks never follow redirects, query DNS or contact reputation services.
- Voice recognition depends on browser and device support and may use the browser's speech service.
- Examples in the incident library and simulator are synthetic education, not real incident reports or adoption metrics.
- There is no authentication, account system, real incident upload, external AI provider, real complaint filing or live deployment.

SATARK is a prototype and does not imply endorsement, partnership or integration with SEBI, NSDL or any public authority.
