# Erlang/OTP 27.3.2 (ssh 5.2.9), before CVE-2025-32433's fix.
FROM erlang:27.3.2
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client && rm -rf /var/lib/apt/lists/*
COPY daemon.erl /app/daemon.erl
WORKDIR /app
RUN erlc daemon.erl
CMD ["erl", "-noshell", "-s", "daemon", "main"]
