# A Rack app serving its stylesheets with Rack::Static, which answers Range
# requests: before 2.2.6.2 (3.0.4.1) each range was matched with
# /(\d*)-(\d*)/, quadratic over a run of digits (CVE-2022-44570); before
# 2.2.8.1 (3.0.9.1) each of many overlapping ranges was answered with the
# file (CVE-2024-26141, the rack-range lab).
require "rack"
use Rack::Static, urls: ["/assets"], root: "public"
run lambda { |env| [200, {"Content-Type" => "text/html"}, ['<html><head><link rel="stylesheet" href="/assets/site.css"></head><body>Hello</body></html>']] }
