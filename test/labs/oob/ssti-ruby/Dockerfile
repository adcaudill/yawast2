FROM ruby:3.4-slim
RUN gem install --no-document sinatra:4.1.1 rackup:2.2.1 webrick:1.9.1
COPY app.rb /app/app.rb
WORKDIR /app
CMD ["ruby", "app.rb"]
