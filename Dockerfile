# FastAPI backend (FaustCloud + OSM) — production image.
#
# IMPORTANT: this app must run as ONE instance / ONE worker. OSM serializes
# per-user Google Drive database access with an in-process asyncio lock, so a
# second worker/process/task could corrupt a user's DB. Scaling horizontally
# requires a distributed lock first (e.g. a Postgres advisory lock).

FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Install dependencies first for better layer caching. psycopg[binary], Pillow
# and PyMuPDF ship self-contained wheels, so no apt build packages are needed.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# App code.
COPY . .

# Run as a non-root user.
RUN useradd --create-home --uid 10001 appuser && chown -R appuser:appuser /app
USER appuser

EXPOSE 8000

# Single uvicorn process (see note above). PORT lets the platform override 8000.
CMD ["sh", "-c", "uvicorn api_app:app --host 0.0.0.0 --port ${PORT:-8000}"]
