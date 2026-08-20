FROM python:3.12.13-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN addgroup --system mcp \
    && adduser --system --ingroup mcp --home /home/mcp mcp \
    && python -m pip install "gti-mcp==0.1.2" "mcp==1.29.0"

USER mcp
WORKDIR /home/mcp

ENTRYPOINT ["gti_mcp"]