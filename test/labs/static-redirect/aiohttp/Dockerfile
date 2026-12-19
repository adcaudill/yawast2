FROM python:3.8-slim
ARG AIOHTTP
WORKDIR /app
RUN pip install --no-cache-dir "aiohttp==$AIOHTTP"
COPY app.py ./
COPY public ./public
CMD ["python", "app.py"]
