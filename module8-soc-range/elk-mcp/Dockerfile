FROM python:3.11-slim
RUN pip install --no-cache-dir "fastmcp==3.4.5" "elasticsearch==8.15.1"
WORKDIR /app
COPY server.py .
COPY probe.py .
CMD ["sleep", "infinity"]
