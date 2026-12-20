# MONAI Label from PyPI at the release given (0.8.5: CVE-2026-133968;
# 0.8.6: fixed), CPU-only PyTorch, serving the radiology sample app over an
# empty studies folder with authentication off (its default).
FROM python:3.11-slim
ARG MONAI=0.8.5
RUN apt-get update && apt-get install -y --no-install-recommends git curl build-essential && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir "torch==2.8.0" "torchvision==0.23.0" --index-url https://download.pytorch.org/whl/cpu \
 && pip install --no-cache-dir "monailabel==${MONAI}" "pydicom<3"
RUN monailabel apps --download --name radiology --output /apps && mkdir -p /studies
EXPOSE 8000
CMD ["monailabel", "start_server", "--app", "/apps/radiology", "--studies", "/studies", "--conf", "models", "segmentation", "--host", "0.0.0.0", "--port", "8000"]
