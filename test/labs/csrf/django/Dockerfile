FROM python:3.12-slim
RUN pip install --no-cache-dir django==5.1.4
COPY app.py /app.py
CMD ["python", "/app.py", "runserver", "0.0.0.0:8000", "--noreload"]
