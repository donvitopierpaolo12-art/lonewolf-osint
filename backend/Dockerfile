# LONEWOLF OSINT — backend image
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY pyproject.toml ./
COPY app ./app
COPY alembic.ini ./
COPY alembic ./alembic

RUN pip install --no-cache-dir . && \
    useradd --create-home --shell /usr/sbin/nologin lonewolf && \
    chown -R lonewolf:lonewolf /app

USER lonewolf

EXPOSE 8000

# --no-proxy-headers keeps request.client as the raw peer; forwarded-header
# trust is enforced at application level (LONEWOLF_TRUSTED_PROXIES only).
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-proxy-headers"]
