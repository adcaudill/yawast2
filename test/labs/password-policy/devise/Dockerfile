FROM ruby:3.3-slim
RUN apt-get update && apt-get install -y --no-install-recommends build-essential libyaml-dev libsqlite3-dev git && rm -rf /var/lib/apt/lists/*
RUN gem install rails -v 8.0.3 --no-document
WORKDIR /app
RUN rails new . --minimal --skip-git --skip-bundle --database=sqlite3 \
 && bundle add devise --version "~> 4.9" \
 && bin/rails generate devise:install \
 && bin/rails generate devise User \
 && bin/rails db:migrate \
 && printf 'Rails.application.routes.draw do\n  devise_for :users\n  root to: redirect("/users/sign_up")\nend\n' > config/routes.rb \
 && sed -i 's/^end$/  config.hosts.clear\nend/' config/environments/development.rb \
 && echo 'User.create!(email: "admin@example.org", password: "Admin-lab-password-1")' | bin/rails runner -
CMD ["bin/rails", "server", "-b", "0.0.0.0", "-p", "3000"]
