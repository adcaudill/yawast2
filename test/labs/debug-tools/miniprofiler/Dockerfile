FROM ruby:3.3-slim
RUN gem install --no-document sinatra rackup webrick rack-mini-profiler
COPY app.rb /app/app.rb
WORKDIR /app
ENV APP_ENV=development RACK_ENV=development
CMD ["ruby", "app.rb"]
