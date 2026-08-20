FROM python:3.12-slim

RUN useradd --create-home --uid 10001 seeder
WORKDIR /app

COPY --chown=seeder:seeder src/seed.py /app/seed.py

USER seeder
CMD ["python", "-u", "/app/seed.py"]
