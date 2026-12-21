# marimo from PyPI at the release given (0.22.5: CVE-2026-39987; 0.23.0:
# fixed), editing an empty notebook with its token authentication on (the
# default), as a server: --headless, on all interfaces.
FROM python:3.12-slim
ARG MARIMO=0.22.5
RUN pip install --no-cache-dir "marimo==${MARIMO}"
WORKDIR /notebooks
RUN printf 'import marimo\napp = marimo.App()\n\nif __name__ == "__main__":\n    app.run()\n' > notebook.py
EXPOSE 2718
CMD ["marimo", "edit", "notebook.py", "--headless", "--host", "0.0.0.0", "--port", "2718", "--token-password", "lab-only-token"]
