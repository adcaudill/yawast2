# The lab's Starlette app (app.py) at the Starlette release given (1.0.0:
# CVE-2026-48710; 1.0.1: fixed), served by uvicorn.
FROM python:3.12-slim
ARG STARLETTE=1.0.0
RUN pip install --no-cache-dir "starlette==${STARLETTE}" uvicorn
WORKDIR /app
COPY app.py .
EXPOSE 8000
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
