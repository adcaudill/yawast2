# A Rack app behind Rack::Deflater, which compresses what the client's
# Accept-Encoding allows: Rack before 2.2.6.4 and 3.0.6.1 split that header
# with /\s*,\s*/, quadratic over a run of spaces (CVE-2023-27539).
require "rack"
use Rack::Deflater
run lambda { |env| [200, {"Content-Type" => "text/html"}, ["<html><body>" + ("Hello. " * 100) + "</body></html>"]] }
