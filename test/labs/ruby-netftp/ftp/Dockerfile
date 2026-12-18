# An anonymous FTP server (pyftpdlib) for web.rb to download from.
FROM python:3.12-alpine
RUN pip install --no-cache-dir pyftpdlib && mkdir -p /srv/ftp && echo lab > /srv/ftp/lab.txt
WORKDIR /srv/ftp
CMD ["python", "-m", "pyftpdlib", "-p", "2121", "-d", "/srv/ftp"]
