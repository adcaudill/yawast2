# Rejetto HFS 3 from npm at the release given (3.2.0: CVE-2026-61500;
# 3.2.1: fixed), with an admin account (so the session signing matters)
# and no explicit cookie_sign_keys, as it ships.
FROM node:20-slim
ARG HFS=3.2.0
RUN npm install -g "hfs@${HFS}" && mkdir -p /data /share && echo "lab file" > /share/readme.txt
WORKDIR /data
EXPOSE 8000
CMD ["hfs", "--port", "8000", "--create-admin", "lab-only-admin-pass", "--cwd", "/data"]
