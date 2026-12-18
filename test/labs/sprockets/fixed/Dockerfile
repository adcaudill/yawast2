# vulhub's Rails 5.0.7 app with Sprockets 3.7.2 (the fix) in place of 3.7.1.
FROM vulhub/rails:5.0.7
RUN sed -i 's/sprockets (3.7.1)/sprockets (3.7.2)/' Gemfile.lock && bundle install
