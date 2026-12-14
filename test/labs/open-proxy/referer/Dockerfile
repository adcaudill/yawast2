FROM python:3.12-slim
RUN pip install --no-cache-dir flask==3.1.* requests==2.32.* gunicorn==23.*
COPY app.py /app/app.py
WORKDIR /app
CMD ["gunicorn", "-b", "0.0.0.0:8000", "-w", "2", "app:app"]
