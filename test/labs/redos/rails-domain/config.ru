# A one-file Rails app whose session cookie is shared with the site's
# subdomains (session_store domain: :all), as sites with several
# subdomains set it. The home page's form stores its CSRF token in the
# session, so every visit writes the cookie, and before 6.1.7.1 and 7.0.4.1
# Rails found the cookie's domain by matching the request's host (which
# X-Forwarded-Host sets) with /[^.]*\.([^.]*|..\...|...\...)$/: quadratic on
# Ruby before 3.2 (CVE-2023-22792).
require "logger"
require "rails"
require "action_controller/railtie"

class LabApp < Rails::Application
  config.root = __dir__
  config.eager_load = false
  config.secret_key_base = "lab" * 22
  config.hosts.clear
  config.session_store :cookie_store, key: "_lab_session", domain: :all
  config.logger = Logger.new($stdout)
  config.log_level = :warn
end

class HomeController < ActionController::Base
  def index
    render html: %(<!doctype html><title>Cookie domain lab: Rails #{Rails.version}, Ruby #{RUBY_VERSION}</title>
<h1>Rails #{Rails.version}, Ruby #{RUBY_VERSION}</h1>
<form action="/subscribe" method="post"><input type="hidden" name="authenticity_token" value="#{form_authenticity_token}">
<input name="email"><button>Subscribe</button></form>).html_safe
  end
end

LabApp.routes.append do
  root "home#index"
end
LabApp.initialize!
run LabApp
