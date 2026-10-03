FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SATARK_API_HOST=0.0.0.0
WORKDIR /app
COPY backend/requirements-postgres.txt /app/backend/requirements-postgres.txt
COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/backend/requirements-postgres.txt
COPY backend/app /app/backend/app
COPY web /app/web
EXPOSE 8000
CMD ["sh", "-c", "uvicorn app.main:app --app-dir /app/backend --host 0.0.0.0 --port ${PORT:-8000}"]
