FROM python:3.12-slim-bookworm
ENV DEBIAN_FRONTEND=noninteractive PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update && apt-get install -y --no-install-recommends tshark wireshark-common tini \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir PyMySQL==1.2.4 cryptography
WORKDIR /app
COPY nas-analysis/*.py /app/
COPY nas-analysis/web /app/web
COPY nas-mysql/receiver/server.py /app/receiver/server.py
COPY nas-bundle/supervisor.py nas-bundle/healthcheck.py /app/
USER 1000:1000
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["python", "/app/supervisor.py"]
