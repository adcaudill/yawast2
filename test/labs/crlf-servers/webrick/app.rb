# A WEBrick servlet that sets the page's language from ?lang=, as sites with
# a language picker do. WEBrick before Ruby 2.4.4 (2.3.7, 2.5.1) wrote header
# values with line breaks as given (CVE-2017-17742). (Its Location is parsed
# as a URI first, which a line break fails, so a redirect isn't the way.)
require "webrick"
server = WEBrick::HTTPServer.new(Port: 3000, BindAddress: "0.0.0.0")
server.mount_proc("/") { |req, res| res["Content-Type"] = "text/html"; res.body = '<html><body><a href="/page?lang=en">English</a></body></html>' }
server.mount_proc("/home") { |req, res| res["Content-Type"] = "text/html"; res.body = "<html><body>Home</body></html>" }
server.mount_proc("/page") do |req, res|
  res["Content-Type"] = "text/html"
  res["Content-Language"] = req.query["lang"] || "en"
  res.body = "<html><body>Page</body></html>"
end
trap("TERM") { server.shutdown }
server.start
