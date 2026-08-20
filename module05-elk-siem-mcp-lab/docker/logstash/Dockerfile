ARG STACK_VERSION=9.4.2
FROM docker.elastic.co/logstash/logstash:${STACK_VERSION}

COPY --chown=logstash:root pipeline/logstash.conf /usr/share/logstash/pipeline/logstash.conf

LABEL org.opencontainers.image.title="ELK SIEM MCP Lab Logstash"
LABEL org.opencontainers.image.description="Logstash ingestion pipeline for production-shaped synthetic security events"
