# A one-file Rails 4.0 app (config.ru) with a globbing route rendered
# implicitly, at the Rails release given (4.0.4: CVE-2014-0130; 4.0.5:
# fixed).
FROM ruby:2.1
ARG RAILS=4.0.4
ENV RAILS=${RAILS}
WORKDIR /app
COPY Gemfile ./
RUN gem install bundler -v 1.17.3 && bundle _1.17.3_ install --jobs 4 --quiet
COPY . .
EXPOSE 3000
CMD ["bundle", "exec", "puma", "-b", "tcp://0.0.0.0:3000", "config.ru"]
