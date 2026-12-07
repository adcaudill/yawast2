FROM python:3.12-slim
ARG MULTIPART
RUN pip install --no-cache-dir fastapi==0.109.0 uvicorn==0.27.0 python-multipart==${MULTIPART}
WORKDIR /app
COPY app.py .
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
