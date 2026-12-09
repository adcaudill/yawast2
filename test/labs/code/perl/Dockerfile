FROM perl:5.40-slim
RUN cpanm -q -n Mojolicious@9.39 >/dev/null
WORKDIR /app
COPY . .
CMD ["perl", "app.pl", "prefork", "-l", "http://*:3000", "-w", "4"]
