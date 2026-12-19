# A Rack app that sends the visitor on to ?next=, as sign-in pages do. Puma
# before 4.3.3 (and 3.12.4) wrote header values with line breaks as given
# (CVE-2020-5247).
require "rack"
run lambda { |env|
  req = Rack::Request.new(env)
  case req.path
  when "/" then [200, {"Content-Type" => "text/html"}, ['<html><body><a href="/go?next=/home">Continue</a></body></html>']]
  when "/home" then [200, {"Content-Type" => "text/html"}, ["<html><body>Home</body></html>"]]
  when "/go" then [302, {"Location" => (req.params["next"] || "/"), "Content-Type" => "text/html"}, ["Redirecting"]]
  else [404, {"Content-Type" => "text/plain"}, ["Not found"]]
  end
}
