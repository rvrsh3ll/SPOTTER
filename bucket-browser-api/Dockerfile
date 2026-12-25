FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# requests[socks] pulls PySocks. A socks5h:// campaign proxy is unusable without it.
RUN pip install --no-cache-dir "requests[socks]>=2.31"

WORKDIR /app
COPY app.py /app/app.py

# scripts/ is bind-mounted at runtime (same pattern as the other sidecars).
ENV SPOTTER_SCRIPTS_DIR=/data/scripts \
    BUCKET_BROWSER_PORT=7054

EXPOSE 7054

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:7054/health')"

CMD ["python3", "/app/app.py"]
