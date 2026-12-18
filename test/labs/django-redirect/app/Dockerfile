# vulhub's Django app (MIT): CommonMiddleware, and a catch-all pattern
# ending in a slash. Built with the Django version given, on vulhub's Python
# 3.7.3: later Pythons' http.server (runserver's) collapse a leading //.
FROM python:3.7.3-slim
ARG DJANGO=2.0.8
RUN pip install --no-cache-dir "django==${DJANGO}"
COPY app.py /usr/src/app.py
WORKDIR /usr/src
CMD ["python", "app.py", "runserver", "0.0.0.0:8000"]
