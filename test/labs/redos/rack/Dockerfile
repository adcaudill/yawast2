# Rack on Puma (WEBrick's own header parsing is quadratic over long values,
# which would hide Rack's).
ARG RUBY=3.1
FROM ruby:${RUBY}
ARG RACK
RUN gem install rack -v ${RACK} && gem install puma -v 6.4.2
WORKDIR /app
COPY config.ru ./
CMD ["puma", "-b", "tcp://0.0.0.0:8000", "config.ru"]
