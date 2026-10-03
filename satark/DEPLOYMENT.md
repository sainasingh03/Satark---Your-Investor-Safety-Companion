# SATARK deployment checklist

The included Docker image serves the browser application and FastAPI from one origin. The application has not been deployed from this workspace.

## Required configuration

- `PORT`: supplied by many container hosts; defaults to `8000` in the Docker command.
- `SATARK_API_HOST=0.0.0.0`
- `DATABASE_URL`: PostgreSQL connection string for persistent hosted history and feedback. The container installs `backend/requirements-postgres.txt`.
- `SATARK_ALLOWED_ORIGINS`: comma-separated, exact browser origins. For the bundled same-origin UI, set this to the deployed app origin.
- `SATARK_API_BASE_URL`: leave blank when UI and API share one origin. For a separate static frontend, set the HTTPS backend base URL and allow the frontend origin in `SATARK_ALLOWED_ORIGINS`.
- `SATARK_AI_PROVIDER=local`: deterministic local rules. This project does not currently send content to an external LLM or reputation service.

Do not put secrets into frontend files or commit `.env`. Prefer the host's secret/environment settings. Do not use localhost URLs for a deployed app.

## Build and run the container locally

From the `satark` project root:

```powershell
docker build -t satark:local .
docker run --rm -p 8000:8000 -e SATARK_API_HOST=0.0.0.0 satark:local
```

Open `http://127.0.0.1:8000`; health is at `/health` and interactive API docs are at `/docs`.

## Deploy to a container host

1. Provision a PostgreSQL database and a Docker web service from this folder.
2. Add the environment variables above in the host's service settings. Set `DATABASE_URL` to the provider's PostgreSQL URL and `SATARK_ALLOWED_ORIGINS` to the exact HTTPS app origin.
3. Use `/health` for the health check path.
4. Deploy the image, then check `/health`, `/docs`, `/api/incidents` and a text analysis from the deployed origin.
5. Verify upload limits, CORS, database persistence, backups and deletion behavior before inviting real users.

The app stores only opt-in analysis metadata (date, source, risk band and rule identifiers), plus helpful/not-helpful feedback. It does not store submitted message text. Educational incident cases are synthetic examples. OCR initializes its model on first use and may require model download access; prewarm or mirror the approved model for restricted deployments.

No external LLM, reputation API, user authentication, email service or real complaint filing is configured. The local deterministic analyzer remains available without those integrations.
