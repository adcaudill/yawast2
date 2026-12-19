FROM ruby:2.6
ARG PUMA
WORKDIR /app
RUN gem install rack -v 2.0.9 && gem install puma -v $PUMA
COPY config.ru ./
CMD ["puma", "-b", "tcp://0.0.0.0:3000", "config.ru"]
