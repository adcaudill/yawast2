# The staff's browser: opens each of the desk's internal pages in turn.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends chromium && rm -rf /var/lib/apt/lists/*
CMD ["sh", "-c", "while :; do for p in tickets subjects log people reports; do chromium --headless --no-sandbox --disable-gpu --disable-dev-shm-usage --timeout=3000 --dump-dom \"http://desk:8001/$p?case=private-1234\" >/dev/null 2>&1; done; sleep 1; done"]
