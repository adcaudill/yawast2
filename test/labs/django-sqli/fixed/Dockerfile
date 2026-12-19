# vulhub's Django image with Django updated to the release given (the fix).
ARG BASE=vulhub/django:4.0.5
FROM ${BASE}
ARG DJANGO=4.0.6
RUN pip install --no-cache-dir "django==${DJANGO}"
