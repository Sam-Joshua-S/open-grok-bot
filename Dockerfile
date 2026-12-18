# syntax=docker/dockerfile:1.7
FROM python:3.12-slim AS builder

WORKDIR /build
RUN pip install --no-cache-dir --upgrade pip hatchling

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip wheel --no-cache-dir --wheel-dir /wheels .

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    GROK_BOT_DATA_DIR=/var/lib/open-grok-bot \
    GROK_BOT_RBAC_POLICY_PATH=/app/policies/rbac.example.yaml \
    GROK_BOT_DOCS_ROOT=/app/docs

RUN groupadd --system grokbot && useradd --system --gid grokbot --create-home grokbot

WORKDIR /app
COPY --from=builder /wheels /wheels
RUN pip install --no-cache-dir /wheels/*.whl && rm -rf /wheels

COPY policies ./policies
COPY docs ./docs

RUN mkdir -p /var/lib/open-grok-bot && chown -R grokbot:grokbot /app /var/lib/open-grok-bot

USER grokbot
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz')" || exit 1

ENTRYPOINT ["grok-bot"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8080"]
