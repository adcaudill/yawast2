FROM python:3.12-slim
RUN pip install --no-cache-dir "flask==3.1.*" "gunicorn==23.*"
WORKDIR /app
COPY app.py .
COPY static static
CMD ["gunicorn", "-b", "0.0.0.0:8000", "app:app"]
