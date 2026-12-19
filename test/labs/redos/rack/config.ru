# A Rack app with a form: posting it makes Rack parse the request's media
# type (Rack::MediaType), whose split /\s*[;,]\s*/ takes quadratic time over
# a run of spaces before Rack 3.0.9.1 and 2.2.8.1 (CVE-2024-25126).
require "rack"
run lambda { |env|
  req = Rack::Request.new(env)
  if req.post?
    name = req.POST["name"].to_s
    [200, {"content-type" => "text/html"}, ["<html><body>Thanks, #{Rack::Utils.escape_html(name)}</body></html>"]]
  else
    [200, {"content-type" => "text/html"}, ['<html><body><form method="post" action="/"><input name="name"><button>Send</button></form></body></html>']]
  end
}
