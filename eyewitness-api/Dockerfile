# EyeWitness (RedSiege) plus the small SPOTTER job API.
# Chromium is the screenshot engine. proxychains4 is how a scan follows the
# campaign proxy: upstream EyeWitness does not point Chromium at --proxy-ip.
# Pinned to the master commit verified when this image was added. A moved
# master fails the checkout check instead of silently changing the tool.
FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DISPLAY=:99 \
    CHROME_HEADLESS=1 \
    CHROME_NO_SANDBOX=1 \
    DOCKER_CONTAINER=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        chromium \
        chromium-driver \
        xvfb \
        proxychains4 \
        ca-certificates \
        git \
 && pip install --no-cache-dir \
        'selenium>=4.29.0' \
        'rapidfuzz>=3.0.0' \
        'netaddr>=0.10.0' \
        'psutil>=5.9.0' \
        'pyvirtualdisplay>=3.0' \
 && rm -rf /var/lib/apt/lists/*

ARG EYEWITNESS_REF=e0988606e784f522fa4312bb70e2067a8fcf9cbe
RUN git clone --depth 1 https://github.com/RedSiege/EyeWitness.git /opt/eyewitness \
 && test "$(git -C /opt/eyewitness rev-parse HEAD)" = "$EYEWITNESS_REF" \
 && rm -rf /opt/eyewitness/.git

WORKDIR /app
COPY app.py /app/app.py

ENV SPOTTER_SCRIPTS_DIR=/data/scripts \
    EYEWITNESS_DATA=/data/eyewitness \
    EYEWITNESS_PORT=7053 \
    EYEWITNESS_PY=/opt/eyewitness/Python/EyeWitness.py

EXPOSE 7053

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:7053/health')"

CMD ["python3", "/app/app.py"]
