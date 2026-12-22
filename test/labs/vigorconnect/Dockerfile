# DrayTek's VigorConnect from its Linux installer, which isn't run: what it
# would install is a zip at its end.
FROM python:3.13-slim-bookworm AS files
ARG VERSION SHA256
ADD --checksum=sha256:$SHA256 https://fw.draytek.com.tw/VigorConnect/v$VERSION/Linux/VigorConnect_Linux_v$VERSION.zip /setup.zip
RUN python3 - <<EOF
import io, zipfile
setup = zipfile.ZipFile("/setup.zip").read("VigorConnectLinuxSetup_$VERSION")
app = zipfile.ZipFile(io.BytesIO(setup))
app.extractall("/app", [n for n in app.namelist() if not n.startswith("Service/grafana/")])
EOF
RUN chmod -R +x /app

FROM --platform=linux/amd64 debian:bookworm-slim
COPY --from=files /app /opt/VigorConnect
WORKDIR /opt/VigorConnect
EXPOSE 9292
# -d: without it, it reads its settings and ends.
CMD ["./VigorConnect", "-d", "-AcsLog", "stdio"]
