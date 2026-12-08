FROM python:3.7-slim
RUN pip install --no-cache-dir "gunicorn==19.9.0"
WORKDIR /app
COPY app.py .
CMD ["gunicorn", "-b", "0.0.0.0:8000", "--keep-alive", "30", "--timeout", "30", "app:app"]
