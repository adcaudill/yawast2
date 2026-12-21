# A one-file Rails app (config.ru) rendering the template a query
# parameter names, at the Rails release given (4.2.5: CVE-2016-0752;
# 4.2.5.1: fixed).
FROM ruby:2.3
ARG RAILS=4.2.5
ENV RAILS=${RAILS}
WORKDIR /app
COPY Gemfile ./
RUN bundle install --jobs 4 --quiet
COPY . .
EXPOSE 3000
CMD ["bundle", "exec", "rackup", "-o", "0.0.0.0", "-p", "3000"]
