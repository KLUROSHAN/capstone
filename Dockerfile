# One image: the built frontend, the FastAPI backend that serves it, and the
# demo target the hosted UI can scan.
#
#   docker build -t load-aware-scanner .
#   docker run --rm -p 8000:8000 -e ACCESS_KEY=choose-a-password load-aware-scanner
#   open http://localhost:8000

# ---- 1. build the frontend ---------------------------------------------------
FROM node:20-alpine AS frontend
WORKDIR /build
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/index.html frontend/vite.config.js ./
COPY frontend/src ./src
RUN npm run build

# ---- 2. the service ----------------------------------------------------------
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FRONTEND_DIST=/srv/frontend/dist \
    PORT=8000

WORKDIR /srv/backend
COPY backend/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/app ./app
COPY backend/targets ./targets
COPY --from=frontend /build/dist /srv/frontend/dist
COPY deploy/start.sh /srv/start.sh

# Run as an ordinary user; Engine 1 writes its per-job files under runs/.
RUN chmod +x /srv/start.sh \
    && useradd --create-home app \
    && mkdir -p /srv/backend/runs \
    && chown -R app:app /srv
USER app

EXPOSE 8000
CMD ["/srv/start.sh"]
