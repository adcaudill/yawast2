# The lab's aiohttp app at the version given.
FROM python:3.11-slim
ARG AIOHTTP=3.9.2
RUN pip install --no-cache-dir "aiohttp==${AIOHTTP}"
WORKDIR /srv
COPY app.py ./
COPY static ./static
CMD ["python", "app.py"]
