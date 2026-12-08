FROM python:3.12-slim
RUN pip install --no-cache-dir "gunicorn==22.0.0"
WORKDIR /app
COPY app.py .
CMD ["gunicorn", "-b", "0.0.0.0:8000", "--keep-alive", "30", "--timeout", "30", "app:app"]
