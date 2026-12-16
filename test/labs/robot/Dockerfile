# The ROBOT lab's Erlang server on the OTP release given (OTP), with a
# self-signed RSA certificate.
ARG OTP=20.1.6
FROM erlang:${OTP}
WORKDIR /lab
RUN openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 30 -subj "/CN=localhost" 2>/dev/null
COPY server.erl .
RUN erlc server.erl
EXPOSE 8443
CMD ["erl", "-noshell", "-run", "server", "main"]
