FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY expenses.py remote_server.py ./
RUN mkdir -p /data
ENV EXPENSE_DB=/data/expenses.json
CMD ["python", "remote_server.py"]
