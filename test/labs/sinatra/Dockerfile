# Ruby with Sinatra at the release given (Rack 3.1: 4.0.0 calls Rack::Logger,
# which later Rack dropped) and Puma, in production.
FROM ruby:3.3
ARG SINATRA
RUN gem install --no-document rack -v 3.1.16 && gem install --no-document sinatra -v ${SINATRA} && gem install --no-document puma rackup
WORKDIR /app
COPY app.rb .
ENV APP_ENV=production
CMD ["ruby", "app.rb"]
