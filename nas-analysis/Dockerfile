FROM python:3.12-slim-bookworm
ENV DEBIAN_FRONTEND=noninteractive PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update && apt-get install -y --no-install-recommends tshark wireshark-common \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir PyMySQL==1.2.4
WORKDIR /app
COPY *.py /app/
COPY web /app/web
USER 1000:1000
CMD ["python", "worker.py"]
