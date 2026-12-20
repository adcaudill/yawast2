# A one-file Rails app whose page renders the template the query names, as
# applications passing params to render did (CVE-2016-0752: a path climbs
# out of app/views, and any file is rendered).
require "rails"
require "action_controller/railtie"

class LabApp < Rails::Application
  config.secret_key_base = "lab-only-secret-key-base-not-a-secret"
  config.eager_load = false
  config.logger = Logger.new($stdout)
  config.consider_all_requests_local = false
  routes.append do
    get "/" => "pages#index"
    get "/page" => "pages#show"
  end
end

class PagesController < ActionController::Base
  prepend_view_path File.expand_path("views", __dir__)

  def index
    render inline: '<html><body><a href="/page?template=welcome">Welcome</a></body></html>'
  end

  def show
    render params[:template]
  end
end

LabApp.initialize!
run LabApp
