FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt \
    && useradd --create-home sentinel
COPY alembic.ini .
COPY migrations migrations
COPY schemas schemas
COPY sentinelflow sentinelflow
COPY fixtures/contracts/cases/awareness-001 fixtures/contracts/cases/awareness-001
COPY fixtures/benchmark/v0.1 fixtures/benchmark/v0.1
USER sentinel
CMD ["uvicorn", "sentinelflow.main:app", "--host", "0.0.0.0", "--port", "8000"]
