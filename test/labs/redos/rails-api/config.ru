# A one-file Rails app with an API behind token authentication
# (authenticate_or_request_with_http_token), logging at the info level, as
# Rails apps do by default. Before 7.1.4.1 (7.0.8.5, 6.1.7.9) Action
# Controller split the Authorization header's token parameters with
# /\s*[,;\t]\s*/ (CVE-2024-47887), and Action Dispatch filtered the logged
# query string with /([^&;=]+)=([^&;=]+)/ (CVE-2024-41128): both quadratic
# on Ruby before 3.2.
require "logger"
require "rails"
require "action_controller/railtie"

class LabApp < Rails::Application
  config.root = __dir__
  config.eager_load = false
  config.secret_key_base = "lab" * 22
  config.hosts.clear
  config.logger = Logger.new($stdout)
  config.log_level = :info
  config.filter_parameters += [:password, :token]
end

class HomeController < ActionController::Base
  def index
    render html: %(<!doctype html><title>Items API: Rails #{Rails.version}, Ruby #{RUBY_VERSION}</title>
<h1>Rails #{Rails.version}, Ruby #{RUBY_VERSION}</h1><a href="/api/items?page=1">Items (needs a token)</a>).html_safe
  end
end

class ItemsController < ActionController::API
  include ActionController::HttpAuthentication::Token::ControllerMethods
  before_action { authenticate_or_request_with_http_token { |token, _| token == "lab-token-1" } }

  def index
    render json: [{id: 1, name: "lamp"}, {id: 2, name: "mug"}]
  end
end

LabApp.routes.append do
  root "home#index"
  get "api/items" => "items#index"
end
LabApp.initialize!
run LabApp
