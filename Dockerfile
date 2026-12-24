FROM node:24-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202 AS ui
WORKDIR /ui
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-fund --no-audit
COPY frontend/ ./
RUN npx vite build

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
COPY --from=ghcr.io/astral-sh/uv:0.13@sha256:8378047194bd6f361220fb1a9af9cebb3f348ae967f2c7d5997d47fc3dd64fe9 /uv /usr/local/bin/uv
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never PATH=/app/.venv/bin:$PATH
COPY pyproject.toml uv.lock README.md LICENSE NOTICE ./
RUN uv sync --frozen --no-dev --no-install-project --no-cache
COPY alembic.ini .env.example ./
COPY backend backend
COPY engine engine
COPY integrations integrations
COPY --from=ui /ui/dist frontend/dist
RUN uv sync --frozen --no-dev --no-cache \
 && useradd --system --uid 10001 --no-create-home ptp \
 && install -d -o ptp /app/data
USER ptp
EXPOSE 8101
HEALTHCHECK --interval=10s --timeout=3s --start-period=30s CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8101/api/v1/health', timeout=2)"]
CMD ["sh", "-c", "ptp migrate && exec ptp serve"]
