FROM python:3.12-slim
RUN pip install --no-cache-dir flask==3.1.* "pyjwt[crypto]==2.10.*" gunicorn==23.*
COPY app.py /app/app.py
WORKDIR /app
# Threads: /account fetches the site's own key set while answering.
CMD ["gunicorn", "-b", "0.0.0.0:8000", "-w", "1", "--threads", "8", "app:app"]
