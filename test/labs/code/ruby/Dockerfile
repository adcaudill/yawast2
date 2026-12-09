FROM ruby:3.4-slim
RUN apt-get update -qq && apt-get install -y -qq build-essential >/dev/null && gem install --no-document sinatra:4.1.1 puma:6.5.0 rackup:2.2.1 >/dev/null
WORKDIR /app
COPY . .
CMD ["ruby", "app.rb"]
