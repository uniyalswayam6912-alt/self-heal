FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/observability/ ./backend/observability/
COPY backend/failure_simulator/ ./backend/failure_simulator/
COPY backend/recovery_coordinator/ ./backend/recovery_coordinator/
COPY backend/recovery_intelligence/ ./backend/recovery_intelligence/

CMD ["python", "-m", "backend.recovery_coordinator.coordinator"]
