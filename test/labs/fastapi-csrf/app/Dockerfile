FROM python:3.9-slim
ARG FASTAPI=0.65.1
RUN pip install --no-cache-dir "fastapi==${FASTAPI}" "uvicorn==0.14.0"
COPY main.py /app/main.py
WORKDIR /app
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
