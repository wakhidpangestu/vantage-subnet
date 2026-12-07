# Production container image for Vantage regional egress witness microservice.
# Deploy one independent instance per target region (e.g., APAC-SG, EU-DE, LATAM-BR).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VANTAGE_WITNESS_HOST=0.0.0.0 \
    VANTAGE_WITNESS_PORT=8096 \
    VANTAGE_WITNESS_REGION=GLOBAL

WORKDIR /app

RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin vantage

COPY pyproject.toml README.md requirements.lock ./
COPY subnet ./subnet
COPY scripts/__init__.py ./scripts/__init__.py
COPY scripts/egress_witness_server.py ./scripts/egress_witness_server.py
COPY scripts/verify_multi_region_egress.py ./scripts/verify_multi_region_egress.py

RUN pip install --no-cache-dir -r requirements.lock \
    && pip install --no-cache-dir --no-deps . \
    && chown -R vantage:vantage /app

USER vantage

EXPOSE 8096

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os,urllib.request; p=os.getenv('PORT', os.getenv('VANTAGE_WITNESS_PORT', '8096')); urllib.request.urlopen(f'http://127.0.0.1:{p}/health', timeout=3)" || exit 1

CMD ["python", "-m", "scripts.egress_witness_server"]
