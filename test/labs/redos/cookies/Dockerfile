# Python at the release given, with Bottle or Tornado at the release given
# (APP: bottle or tornado).
ARG PYTHON
FROM python:${PYTHON}-slim
ARG APP
ARG VERSION
RUN pip install --no-cache-dir "${APP}==${VERSION}"
COPY ${APP}_app.py /app.py
ENV PYTHONUNBUFFERED=1
CMD ["python", "/app.py"]
