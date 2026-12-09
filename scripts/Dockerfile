FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY gen_logs.py stream_generator.py ./
CMD ["python", "-u", "stream_generator.py"]
