# A one-file Rails 4.0 app with a globbing route whose action is rendered
# implicitly, as the guides showed (CVE-2014-0130: the action climbs out of
# app/views, and any file is rendered).
require "rails"
require "action_controller/railtie"

class LabApp < Rails::Application
  config.secret_key_base = "lab-only-secret-key-base-not-a-secret"
  config.eager_load = false
  config.logger = Logger.new($stdout)
  config.consider_all_requests_local = false
  routes.append do
    root to: "docs#index"
    get "/docs/*action", controller: "docs"
  end
end

class DocsController < ActionController::Base
  prepend_view_path File.expand_path("views", __dir__)

  def index
    render inline: '<html><body><a href="/docs/intro">Intro</a></body></html>'
  end

  # No method for other actions: Rails renders the template the action
  # names, docs/<action> (an implicit render).
end

LabApp.initialize!
run LabApp
