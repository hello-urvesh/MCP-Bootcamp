FROM thehiveproject/cortex:3.1.8
USER root
# The base image ships an Amazon Corretto apt source whose GPG key is expired, which breaks
# apt-get update. Remove that source only (Java stays installed), then add Python + libmagic.
RUN set -eux; \
    rm -f /etc/apt/sources.list.d/*corretto* 2>/dev/null || true; \
    sed -i '/corretto/d' /etc/apt/sources.list 2>/dev/null || true; \
    apt-get update; \
    apt-get install -y --no-install-recommends python3 python3-pip libmagic1 ca-certificates; \
    rm -rf /var/lib/apt/lists/*
COPY analyzers /opt/cortex/analyzers
RUN set -eux; \
    (python3 -m pip install --no-cache-dir -r /opt/cortex/analyzers/VirusTotal/requirements.txt \
      || python3 -m pip install --no-cache-dir --break-system-packages -r /opt/cortex/analyzers/VirusTotal/requirements.txt); \
    chmod +x /opt/cortex/analyzers/VirusTotal/*.py
