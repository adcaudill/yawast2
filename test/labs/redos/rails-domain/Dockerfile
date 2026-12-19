ARG RUBY
FROM ruby:${RUBY}-slim
ARG RAILS
RUN apt-get update && apt-get install -y --no-install-recommends build-essential && rm -rf /var/lib/apt/lists/* \
 && gem install --no-document rails -v ${RAILS} && gem install --no-document puma -v 6.4.3
WORKDIR /app
COPY config.ru .
CMD ["puma", "-b", "tcp://0.0.0.0:8000", "-t", "1:1", "config.ru"]
