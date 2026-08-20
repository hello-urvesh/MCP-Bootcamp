FROM python:3.11-slim
RUN pip install --no-cache-dir "elasticsearch==8.15.1"
WORKDIR /app
COPY seed.py .
CMD ["python", "seed.py"]
