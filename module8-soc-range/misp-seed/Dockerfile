FROM python:3.11-slim
RUN pip install --no-cache-dir "httpx==0.28.1"
WORKDIR /app
COPY seed.py .
CMD ["python", "seed.py"]
