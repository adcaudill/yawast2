# Rails 8 with ActionCable, in one file. The connection identifies the
# visitor by an encrypted cookie the page sets, and rejects connections
# without one, as the Rails guide's connection does with its user.
#   SAFE unset: disable_request_forgery_protection = true (any origin; the
#               setting answers given for "Request origin not allowed")
#   SAFE=1:     Rails' production default: the origin must be the site's own
#               (allow_same_origin_as_host)
require "rails"
require "action_controller/railtie"
require "action_cable/engine"

class LabApp < Rails::Application
  config.load_defaults 8.0
  config.root = __dir__
  config.eager_load = false
  config.secret_key_base = "websocket-lab-" * 8
  config.hosts.clear
  config.logger = Logger.new($stdout)
  config.log_level = :info
  config.action_cable.cable = { "adapter" => "async" }
  config.action_cable.mount_path = "/cable"
  config.action_cable.disable_request_forgery_protection = ENV["SAFE"] != "1"
  config.force_ssl = false
  config.assume_ssl = false
end

module ApplicationCable
  class Connection < ActionCable::Connection::Base
    identified_by :visitor

    def connect
      self.visitor = cookies.encrypted[:visitor] || reject_unauthorized_connection
    end
  end

  class Channel < ActionCable::Channel::Base
  end
end

class PagesController < ActionController::Base
  def index
    cookies.encrypted[:visitor] ||= "visitor-#{SecureRandom.hex(3)}"
    render html: <<~HTML.html_safe
      <!doctype html><title>Board</title><h1>Board</h1>
      <script type="module">
      import { createConsumer } from "https://cdn.jsdelivr.net/npm/@rails/actioncable@8/+esm";
      const consumer = createConsumer("/cable");
      </script>
    HTML
  end
end

Rails.application.initialize!
Rails.application.routes.draw { root "pages#index" }
run Rails.application
