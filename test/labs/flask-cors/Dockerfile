FROM python:3.12-slim
ARG FLASK_CORS
RUN pip install --no-cache-dir flask "flask-cors==${FLASK_CORS}"
COPY app.py /app.py
CMD ["python", "/app.py"]
