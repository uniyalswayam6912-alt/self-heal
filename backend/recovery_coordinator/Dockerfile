FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/observability/ ./backend/observability/
COPY backend/recovery_coordinator/ ./backend/recovery_coordinator/

CMD ["python", "-m", "backend.recovery_coordinator.coordinator"]
