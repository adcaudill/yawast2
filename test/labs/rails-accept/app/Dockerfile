# vulhub's recipe (rails/CVE-2019-5418): a controller that renders a file
# with render file:, so Rails picks the template from the Accept header.
# RAILS=5.2.2.1 (the fix) bumps the gem first.
FROM vulhub/rails:5.2.2
ARG RAILS=5.2.2
RUN set -ex \
    && if [ "$RAILS" != "5.2.2" ]; then \
         sed -i "s/gem 'rails', '= 5.2.2'/gem 'rails', '= $RAILS'/" Gemfile && echo >> Gemfile \
         && for g in rails-html-sanitizer loofah nokogiri; do \
              echo "gem '$g', '= $(sed -n "s/^    $g (\([0-9.]*\))$/\1/p" Gemfile.lock)'" >> Gemfile; done \
         && bundle update --conservative rails actionpack actionview activesupport activemodel activerecord actioncable actionmailer activejob activestorage railties; \
       fi \
    && rails generate controller vulhub \
    && printf '%s\n' 'class VulhubController < ApplicationController' '  def index' \
         '    render file: "#{Rails.root}/public/robots.txt"' '  end' 'end' > app/controllers/vulhub_controller.rb \
    && printf '%s\n' 'Rails.application.routes.draw do' "  get 'robots', to: 'vulhub#index'" 'end' > config/routes.rb
