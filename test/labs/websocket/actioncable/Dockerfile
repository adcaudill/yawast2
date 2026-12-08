FROM ruby:3.3
WORKDIR /app
COPY Gemfile .
RUN bundle install --jobs 4
COPY config.ru .
ENV RAILS_ENV=production
CMD ["bundle", "exec", "puma", "-b", "tcp://0.0.0.0:8080", "config.ru"]
