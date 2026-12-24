FROM python:3.12-slim
RUN pip install --no-cache-dir flask==3.1.0 bleach==6.2.0
WORKDIR /app
COPY app.py helpdesk.py ./
CMD ["python", "app.py"]
