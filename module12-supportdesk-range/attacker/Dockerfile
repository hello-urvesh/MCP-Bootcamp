FROM python:3.11-slim
RUN pip install --no-cache-dir "fastmcp==3.4.4"
WORKDIR /app
COPY cli.py verify.py ./
CMD ["sleep", "infinity"]
