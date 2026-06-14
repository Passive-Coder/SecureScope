# SecureScope backend: FastAPI + Typer CLI (also the engine for the Action).
FROM python:3.12-slim AS base

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

# git is required for repository ingestion (Stage 01 clone).
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install dependencies first for better layer caching.
COPY requirements.txt ./
RUN pip install -r requirements.txt

# Install the package so the `securescope` CLI is on PATH.
COPY pyproject.toml ./
COPY app ./app
RUN pip install --no-deps .

EXPOSE 8000

# Default: run the API. Override the entrypoint to use the CLI:
#   docker run --rm securescope-backend securescope scan .
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0) if urllib.request.urlopen('http://127.0.0.1:8000/health').status==200 else sys.exit(1)" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
