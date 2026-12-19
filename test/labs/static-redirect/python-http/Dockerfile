# Python's http.server serving a directory, as `python -m http.server`
# does: its directory redirect (/docs to /docs/) kept a leading // before
# Python 3.10.6 (CVE-2021-28861).
ARG PYTHON
FROM python:${PYTHON}-slim
WORKDIR /srv
COPY public ./
CMD ["python", "-m", "http.server", "3000"]
