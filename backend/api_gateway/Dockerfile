FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/api_gateway/ ./backend/api_gateway/
COPY backend/observability/ ./backend/observability/
COPY backend/failure_simulator/ ./backend/failure_simulator/
COPY backend/recovery_coordinator/ ./backend/recovery_coordinator/
COPY backend/recovery_intelligence/ ./backend/recovery_intelligence/
COPY backend/dashboard/ ./backend/dashboard/
COPY backend/auth_service/ ./backend/auth_service/
COPY alembic.ini ./alembic.ini
COPY migrations/ ./migrations/

EXPOSE 8000

CMD ["uvicorn", "backend.api_gateway.main:app", "--host", "0.0.0.0", "--port", "8000"]
