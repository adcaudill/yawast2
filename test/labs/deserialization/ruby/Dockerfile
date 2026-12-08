FROM ruby:3.3-slim
RUN gem install --no-document sinatra -v 4.1.1 && gem install --no-document rackup webrick
WORKDIR /app
COPY app.rb .
CMD ["ruby", "app.rb"]
