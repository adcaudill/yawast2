FROM python:3.6-slim
ARG GUNICORN
WORKDIR /app
RUN pip install --no-cache-dir "gunicorn==$GUNICORN"
COPY app.py ./
CMD ["gunicorn", "-b", "0.0.0.0:3000", "app:app"]
