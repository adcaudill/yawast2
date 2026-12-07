# A one-file Rails app. fresh_when compares If-None-Match with the page's
# ETag through ActionDispatch, which split the header with /\s*,\s*/
# (CVE-2023-22795; fixed in 7.0.4.1, and not affected on Ruby 3.2, whose
# regex engine memoizes). /search is the lab's shared pattern on Onigmo.
require "logger"
require "rails"
require "action_controller/railtie"

class LabApp < Rails::Application
  config.root = __dir__
  config.eager_load = false
  config.secret_key_base = "lab" * 22
  config.hosts.clear
  config.logger = Logger.new($stdout)
  config.log_level = :warn
end

class HomeController < ActionController::Base
  NAME = /^(\w+\s?)*$/

  def index
    fresh_when(etag: "home-v1", public: true)
    return if performed?
    render html: %(<!doctype html><title>ReDoS lab: Rails #{Rails.version}, Ruby #{RUBY_VERSION}</title>
<h1>Rails #{Rails.version}, Ruby #{RUBY_VERSION}</h1>
<form action="/search"><input name="q" value="alice"><button>Search</button></form>).html_safe
  end

  def search
    render plain: NAME.match?(params[:q].to_s) ? "valid" : "invalid"
  end
end

LabApp.routes.append do
  root "home#index"
  get "search" => "home#search"
end
LabApp.initialize!
run LabApp
