FROM python:3.12-slim
RUN pip install --no-cache-dir flask==3.1.0 flask-wtf==1.2.2
COPY app.py /app.py
CMD ["flask", "--app", "/app.py", "run", "--host", "0.0.0.0", "--port", "8000"]
