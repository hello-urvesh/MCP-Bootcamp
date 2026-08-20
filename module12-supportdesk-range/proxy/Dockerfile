FROM python:3.11-slim
RUN pip install --no-cache-dir "aiohttp==3.10.11"
WORKDIR /app
COPY proxy.py .
EXPOSE 8000
CMD ["python", "proxy.py"]
