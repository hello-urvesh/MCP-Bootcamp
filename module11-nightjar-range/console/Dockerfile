FROM python:3.11-slim
RUN pip install --no-cache-dir "fastmcp==3.4.4" "elasticsearch==8.15.1" "fastapi==0.141.1" "uvicorn==0.52.1" "ollama==0.6.2"
WORKDIR /app
COPY app.py .
COPY static ./static
EXPOSE 8501
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8501"]
