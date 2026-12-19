# A Rack app with a form: posting it makes Rack parse the request's media
# type (Rack::MediaType), whose split /\s*[;,]\s*/ takes quadratic time over
# a run of spaces before Rack 3.0.9.1 and 2.2.8.1 (CVE-2024-25126). Its
# canonical link is the request's URL, so Rack works out the host, from the
# Forwarded header first in Rack 3.0, which it split with /\s*;\s*/ and
# /\s*,\s*/ before 3.0.9.1 (CVE-2024-26146).
require "rack"
run lambda { |env|
  req = Rack::Request.new(env)
  if req.post?
    name = req.POST["name"].to_s
    [200, {"content-type" => "text/html"}, ["<html><body>Thanks, #{Rack::Utils.escape_html(name)}</body></html>"]]
  else
    canonical = Rack::Utils.escape_html(req.url)
    [200, {"content-type" => "text/html"}, [%(<html><head><link rel="canonical" href="#{canonical}"></head><body><form method="post" action="/"><input name="name"><button>Send</button></form></body></html>)]]
  end
}
