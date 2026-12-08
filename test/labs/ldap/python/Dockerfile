FROM python:3.12-slim
RUN pip install --no-cache-dir flask==3.0.3 ldap3==2.9.1 gunicorn==22.0.0
COPY app.py /app/app.py
WORKDIR /app
CMD ["gunicorn", "-b", "0.0.0.0:8000", "-w", "2", "app:app"]
