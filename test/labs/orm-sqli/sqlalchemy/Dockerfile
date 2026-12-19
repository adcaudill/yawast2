FROM python:3.7-slim
ARG SQLALCHEMY
RUN pip install --no-cache-dir "sqlalchemy==${SQLALCHEMY}" "flask==1.1.4" "markupsafe==2.0.1" "jinja2==2.11.3" "itsdangerous==1.1.0" "werkzeug==1.0.1"
WORKDIR /app
COPY app.py ./
CMD ["python", "app.py"]
