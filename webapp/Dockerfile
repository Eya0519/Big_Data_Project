FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
EXPOSE 8000
# Un seul processus, plusieurs threads : nécessaire aux WebSocket (logs en direct)
CMD ["gunicorn", "-b", "0.0.0.0:8000", "--workers", "1", "--threads", "32", "--timeout", "60", "app:app"]
