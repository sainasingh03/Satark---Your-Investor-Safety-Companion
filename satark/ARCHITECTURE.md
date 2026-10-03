# SATARK — VS Code file-by-file guide

## Project layout

```text
satark/
├── ARCHITECTURE.md                    This project map and VS Code setup
├── README.md                          Feature overview, privacy and local commands
├── DEPLOYMENT.md                      Docker and hosted deployment checklist
├── Dockerfile                         Container image for the full-stack app
├── .dockerignore                      Excludes local state and development files
├── run.ps1                            Windows venv setup and local FastAPI launcher
├── web/
│   ├── index.html                     Accessible app shell and navigation
│   ├── app.css                        Responsive design, components and motion rules
│   ├── app.js                         SPA routes, interactions, API and browser voice
│   └── languages.js                  Offline translations for navigation labels
└── backend/
    ├── .env.example                   Local/provider/database/CORS configuration example
    ├── .gitignore                     Ignores virtualenv, secrets, cache and SQLite files
    ├── requirements.txt               Local SQLite backend dependencies
    ├── requirements-postgres.txt      Optional PostgreSQL driver for hosted use
    ├── app/
    │   ├── __init__.py                Python package marker
    │   ├── main.py                    FastAPI endpoints, validation, security and web serving
    │   └── services/
    │       ├── __init__.py            Services package marker
    │       ├── content.py             File validation, screenshot OCR and document extraction
    │       ├── database.py            SQLite/PostgreSQL privacy-minimal history and feedback
    │       ├── incidents.py           Searchable synthetic case studies and lessons API data
    │       ├── language.py             Script detection, output language and sensitive redaction
    │       ├── providers.py            Local deterministic response provider and safe fallback
    │       └── risk.py                 Risk rules, URL parsing, claims and response structure
    └── tests/
        ├── __init__.py                 Tests package marker
        ├── test_content.py             Upload and extraction validation tests
        ├── test_risk.py                Risk, URL, claim and guardrail tests
        └── test_services.py            Language, incidents, persistence and API-service tests
```

`backend/satark.sqlite3` is created when the application runs. It is intentionally excluded from the source ZIP. `backend/.venv`, `__pycache__` and OCR model caches are local generated files, not source files.

## Open and run in VS Code (Windows)

1. Extract `SATARK-VSCode-Source.zip`.
2. In VS Code choose **File → Open Folder…** and select the inner `satark` folder (the folder containing `run.ps1`).
3. Open **Terminal → New Terminal** and run:

   ```powershell
   .\run.ps1
   ```

4. Wait for setup and open the URL printed in the terminal (normally **http://127.0.0.1:8000**). The first run installs Python packages; first OCR use may download/initialize its model.
5. Keep the terminal open while SATARK is running. Press **Ctrl+C** in that terminal to stop it.

Python 3.10+ is required. `run.ps1` checks the selected port first. If this SATARK version is already listening, it prints that URL instead of starting a duplicate. If an older SATARK version owns the port, the script starts the updated app on the next free local port. If an unrelated application owns the configured port, set `SATARK_API_PORT` in `backend/.env` to a free port.

## Check the project

With dependencies installed, use another VS Code terminal at the project root:

```powershell
& .\backend\.venv\Scripts\python.exe -m unittest discover -s .\backend\tests -v
```

FastAPI API docs are at **http://127.0.0.1:8000/docs** and health is **http://127.0.0.1:8000/health**.

## Where to make changes

- `web/index.html`: app shell, navigation and language picker.
- `web/app.css`: colors, typography, responsive layout, focus states and reduced motion.
- `web/app.js`: browser routes, analysis interactions, API calls, history, incident search and voice.
- `web/languages.js`: translated shared navigation labels.
- `backend/app/main.py`: API routes, Pydantic request validation, upload flow, headers and CORS.
- `backend/app/services/risk.py`: explainable risk patterns, URL structure, claim extraction and structured response.
- `backend/app/services/language.py`: supported locale codes, script detection and common secret redaction.
- `backend/app/services/content.py`: upload signature, MIME, size and extraction handling.
- `backend/app/services/incidents.py`: version-controlled synthetic case studies searchable by title, category and warning-signal code.
- `backend/app/services/database.py`: SQLite by default; PostgreSQL when `DATABASE_URL` is set. Only opt-in check metadata and feedback votes are persisted.
- `backend/app/services/providers.py`: deterministic local language response; no external LLM call is enabled.

Stop and restart the server after backend changes with **Ctrl+C** then ` .\run.ps1`. Browser-side changes can be refreshed in the browser.

## Storage and language behavior

History is off by default. When enabled, only time, source type, risk band and rule codes are stored, never submitted content or OCR text. Learning completion is held in this browser's local storage. Analysis uses deterministic phrase checks; automatic language selection uses script ranges and a small romanized-Hinglish word list. Detailed explanations are not fully translated for every language, so consult the English source text if a translated explanation is unclear.
