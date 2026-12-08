FROM python:3.12-slim
RUN pip install --no-cache-dir "django==5.2.*" "channels==4.2.*" "daphne==4.1.*"
WORKDIR /app
COPY lab lab
ENV DJANGO_SETTINGS_MODULE=lab.settings
CMD ["daphne", "-b", "0.0.0.0", "-p", "8000", "lab.asgi:application"]
