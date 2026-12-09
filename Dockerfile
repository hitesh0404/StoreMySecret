# =====================================
# Stage 1: Build React Frontend
# =====================================

FROM node:22-alpine AS frontend-builder

WORKDIR /frontend

COPY frontend/package.json ./

RUN npm install

COPY frontend/ ./

RUN npm run build


# =====================================
# Stage 2: FastAPI Runtime
# =====================================

FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV DB_PATH=/app/data/app.db

# Install Python dependencies

COPY backend/requirements.txt ./

RUN pip install --no-cache-dir -r requirements.txt

# Create application user

RUN useradd --create-home appuser

# Copy FastAPI backend

COPY --chown=appuser:appuser backend/ /app/backend/

# Copy compiled React frontend

COPY --from=frontend-builder \
    --chown=appuser:appuser \
    /frontend/dist /app/frontend/dist

# Fix ownership and permissions

RUN mkdir -p /app/data \
    && chown -R appuser:appuser /app \
    && chmod -R u+rwX /app

USER appuser

WORKDIR /app

EXPOSE 8000

CMD ["uvicorn", "backend.main:app", \
     "--host", "0.0.0.0", \
     "--port", "8000"]
