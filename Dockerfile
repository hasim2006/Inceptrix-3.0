FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AIRLOCK_WEB_HOST=0.0.0.0 \
    AIRLOCK_API_URL=http://127.0.0.1:8080 \
    PORT=4173

WORKDIR /app

# Install Node.js 22 LTS for web/server.mjs
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates gnupg \
    && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md LICENSE ./
COPY src/ ./src/
RUN python -m pip install --no-cache-dir --upgrade pip \
    && python -m pip install --no-cache-dir -e .

COPY contracts/ ./contracts/
COPY docs/ ./docs/
COPY examples/ ./examples/
COPY isolation/ ./isolation/
COPY manifests/ ./manifests/
COPY models/ ./models/
COPY policies/ ./policies/
COPY scripts/ ./scripts/
COPY web/ ./web/

RUN sed -i 's/\r$//' /app/scripts/docker-entrypoint.sh \
    && chmod +x /app/scripts/docker-entrypoint.sh

EXPOSE 4173

CMD ["/app/scripts/docker-entrypoint.sh"]
