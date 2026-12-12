FROM python:3.12-alpine
RUN apk add --no-cache bind-tools && pip install --no-cache-dir flask==3.1.1 lxml==6.0.0
WORKDIR /app
COPY app.py .
CMD ["python", "app.py"]
