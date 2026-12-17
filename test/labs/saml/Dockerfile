FROM python:3.13-slim
RUN pip install --no-cache-dir lxml==6.2.1 signxml==5.4.0 cryptography==51.0.1 python3-saml==1.16.0 xmlsec==1.3.18
COPY genkey.py idp.py sp.py sp_fixed.py /app/
WORKDIR /app
