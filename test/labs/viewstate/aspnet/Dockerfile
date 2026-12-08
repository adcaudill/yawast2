# ASP.NET WebForms on Mono (xsp4), with the ViewState configuration in
# MODE: nomac (enableViewStateMac="false"), default (MAC on), encrypted
# (MAC on and viewStateEncryptionMode="Always").
FROM mono:6.12
# Debian 10's repositories have moved to the archive.
RUN printf 'deb http://archive.debian.org/debian buster main\ndeb http://archive.debian.org/debian-security buster/updates main\n' > /etc/apt/sources.list \
 && apt-get -o Acquire::Check-Valid-Until=false update -qq \
 && apt-get install -y -qq mono-xsp4 >/dev/null && rm -rf /var/lib/apt/lists/*
ARG MODE=default
WORKDIR /app
COPY Default.aspx ./
COPY web.$MODE.config ./web.config
CMD ["xsp4", "--port", "8080", "--address", "0.0.0.0", "--nonstop", "--root", "/app"]
