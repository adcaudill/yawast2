# The Streamlit release given, running app.py.
FROM python:3.9-slim
ARG STREAMLIT=1.11.0
RUN pip install --no-cache-dir "streamlit==${STREAMLIT}" "altair<5" "protobuf<4"
WORKDIR /app
COPY app.py ./
COPY frontend ./frontend
EXPOSE 8501
CMD ["streamlit", "run", "app.py", "--server.address=0.0.0.0", "--server.headless=true"]
