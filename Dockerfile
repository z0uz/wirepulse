FROM python:3.12-slim

LABEL org.opencontainers.image.title="advanced-packet-monitor" \
      org.opencontainers.image.description="Live network security monitor with detections, alerting, AI analyst and web dashboard" \
      org.opencontainers.image.source="https://github.com/z0uz/advanced-packet-monitor" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NETMON_HOST=0.0.0.0 \
    NETMON_DATA_DIR=/data \
    NETMON_SERVER=waitress

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tshark tcpdump iproute2 curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt maxminddb brotli

COPY . .
RUN mkdir -p /data

VOLUME ["/data"]
EXPOSE 9000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${NETMON_PORT:-9000}/healthz" >/dev/null || exit 1

# Live capture needs: docker run --net=host --cap-add=NET_RAW --cap-add=NET_ADMIN ...
ENTRYPOINT ["python3", "advanced_packet_monitor.py"]
