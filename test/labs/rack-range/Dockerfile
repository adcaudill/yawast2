FROM ruby:3.1
ARG RACK
RUN gem install rack -v ${RACK} && gem install puma -v 6.4.2
WORKDIR /app
COPY config.ru ./
COPY public ./public
CMD ["puma", "-b", "tcp://0.0.0.0:8000", "config.ru"]
