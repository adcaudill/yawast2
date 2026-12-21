FROM python:3.8
ARG UVICORN
WORKDIR /app
# uvloop and httptools as they were in 2020: later ones need a newer uvicorn.
RUN pip install --no-cache-dir "uvicorn==$UVICORN" "uvloop==0.14.0" "httptools==0.1.1"
COPY app.py ./
CMD ["uvicorn", "--host", "0.0.0.0", "--port", "3000", "app:app"]
