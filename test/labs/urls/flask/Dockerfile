FROM python:3.13-slim
RUN pip install --no-cache-dir flask==3.1.0 flask-cors==5.0.1 gunicorn==23.0.0
WORKDIR /app
COPY app.py .
CMD ["gunicorn", "-b", "0.0.0.0:8000", "app:app"]
