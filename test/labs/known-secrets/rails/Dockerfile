# A new Rails 8 app whose page carries a CSRF token (so it sets the
# session cookie), with SECRET_KEY_BASE from the environment.
FROM ruby:3.3-slim
RUN apt-get update -qq && apt-get install -y -qq build-essential libyaml-dev >/dev/null && gem install rails -v 8.0.2 --no-document >/dev/null
RUN rails new /app --minimal --skip-git --skip-bundle --skip-test --skip-system-test >/dev/null && cd /app && bundle install --quiet
WORKDIR /app
RUN bin/rails generate controller pages home --skip-routes >/dev/null && \
    echo 'Rails.application.routes.draw { root "pages#home" }' > config/routes.rb && \
    printf '<h1>Notes</h1>\n<%%= form_with url: "/" do %%><%% end %%>\n' > app/views/pages/home.html.erb
ENV RAILS_ENV=production RAILS_LOG_TO_STDOUT=1 RAILS_SERVE_STATIC_FILES=1
CMD ["bin/rails", "server", "-b", "0.0.0.0", "-p", "3000"]
