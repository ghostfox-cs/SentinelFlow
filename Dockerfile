FROM python:3.12.16-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

ARG SENTINELFLOW_REVISION
LABEL org.opencontainers.image.revision="$SENTINELFLOW_REVISION" org.opencontainers.image.version="0.1.1"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 SENTINELFLOW_REVISION=$SENTINELFLOW_REVISION
WORKDIR /app
COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt \
    && python -m pip check \
    && useradd --create-home sentinel
COPY LICENSE alembic.ini .
COPY migrations migrations
COPY schemas schemas
COPY sentinelflow sentinelflow
COPY fixtures/contracts/cases/awareness-001 fixtures/contracts/cases/awareness-001
COPY fixtures/benchmark fixtures/benchmark
USER sentinel
CMD ["uvicorn", "sentinelflow.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--no-proxy-headers"]
