FROM python:3.12-slim
RUN pip install --no-cache-dir "django==5.1.*" "graphene-django==3.2.*"
WORKDIR /app
COPY app.py schema.graphql ./
CMD ["python", "app.py", "runserver", "0.0.0.0:8000", "--noreload"]
