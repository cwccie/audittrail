FROM python:3.11-slim

LABEL maintainer="Corey Wade <corey@cwccie.com>"
LABEL description="AuditTrail - AI system governance logger"

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src/ src/

RUN pip install --no-cache-dir .

RUN useradd --create-home --shell /bin/bash audittrail
USER audittrail

VOLUME ["/data"]

ENV AUDITTRAIL_LOG_PATH=/data/audit.jsonl

ENTRYPOINT ["audittrail"]
CMD ["--help"]
