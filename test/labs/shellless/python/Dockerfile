# Flask installed into a virtualenv on Chainguard's -dev image (which has
# pip and a shell), copied onto the minimal image, which has neither.
FROM cgr.dev/chainguard/python:latest-dev AS build
WORKDIR /app
RUN python -m venv /app/venv && /app/venv/bin/pip install --no-cache-dir flask==3.1.2

FROM cgr.dev/chainguard/python:latest
WORKDIR /app
COPY --from=build /app/venv /app/venv
COPY app.py .
ENV PATH=/app/venv/bin:$PATH
ENTRYPOINT ["/app/venv/bin/python", "app.py"]
