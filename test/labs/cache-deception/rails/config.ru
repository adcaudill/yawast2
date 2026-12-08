# Rails 8 in one file: /account renders the visitor's page. Rails reads an
# extension as the response format, so /account.css is an error, and
# formats Rails knows no template for are worth trying (/account.ico).
require "rails"
require "action_controller/railtie"

class LabApp < Rails::Application
  config.load_defaults 8.0
  config.root = __dir__
  config.eager_load = false
  config.secret_key_base = "cache-lab-" * 8
  config.hosts.clear
  config.logger = Logger.new($stdout)
  config.log_level = :info
  config.force_ssl = false
  config.assume_ssl = false
end

class PagesController < ActionController::Base
  def visitor
    cookies.encrypted[:visitor] ||= "visitor-#{SecureRandom.hex(3)}"
  end

  def index
    visitor
    render html: '<!doctype html><title>Shop</title><link rel="stylesheet" href="/static/app.css"><h1>Shop</h1><a href="/account">Your account</a>'.html_safe
  end

  def account
    render html: "<!doctype html><title>Account</title><link rel=\"stylesheet\" href=\"/static/app.css\"><h1>Your account</h1><p>Signed in as #{ERB::Util.h(visitor)}</p><p>Card ending 4242, balance $1,234.56</p>".html_safe
  end

  def css
    render plain: "body { font-family: sans-serif; }", content_type: "text/css"
  end
end

Rails.application.initialize!
Rails.application.routes.draw do
  root "pages#index"
  get "/account", to: "pages#account"
  get "/static/app.css", to: "pages#css", format: false
end
run Rails.application
