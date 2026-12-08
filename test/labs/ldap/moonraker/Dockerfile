FROM python:3.11-slim
ARG VERSION
RUN apt-get update && apt-get install -y --no-install-recommends git gcc libjpeg-dev zlib1g-dev libsodium-dev curl iproute2 && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 --branch ${VERSION} https://github.com/Arksine/moonraker.git /moonraker \
 && pip install --no-cache-dir -r /moonraker/scripts/moonraker-requirements.txt
COPY moonraker.conf /data/config/moonraker.conf
WORKDIR /moonraker
CMD ["python", "moonraker/moonraker.py", "-d", "/data", "-c", "/data/config/moonraker.conf"]
