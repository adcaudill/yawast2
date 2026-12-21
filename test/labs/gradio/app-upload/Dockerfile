# An UploadButton feeding a File output (CVE-2024-1728: a file input takes
# any path of the server's), at the Gradio version given (huggingface_hub
# pinned: later releases drop HfFolder, which 4.x imports).
FROM python:3.9-slim
ARG GRADIO=4.13.0
RUN mkdir /app && pip install --no-cache-dir "gradio==${GRADIO}" "fastapi==0.112.4" "pydantic==2.8.2" "huggingface_hub<0.26"
WORKDIR /app
COPY app.py /app/app.py
EXPOSE 7860
ENV GRADIO_SERVER_NAME="0.0.0.0"
CMD ["python", "app.py"]
