FROM python:3.11-slim
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir "fastmcp==3.4.4" "elasticsearch==8.15.1"
WORKDIR /app
COPY server.py .
EXPOSE 8000
CMD ["python", "server.py"]
