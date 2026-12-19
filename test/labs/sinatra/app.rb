# A small Sinatra site whose account page redirects to sign in: Sinatra
# builds the redirect's absolute URL from the request's host, which
# X-Forwarded-Host sets (CVE-2024-21510). 4.1.0's fix is host
# authorization, on by default only in development: in production it
# applies with permitted_hosts set (PERMITTED_HOSTS, comma-separated).
require "sinatra"
set :bind, "0.0.0.0"
set :port, 4567
if ENV["PERMITTED_HOSTS"].to_s != ""
  set :host_authorization, {permitted_hosts: ENV["PERMITTED_HOSTS"].split(",")}
end
get("/") { %(<!doctype html><title>Shop</title><a href="/account">Account</a> <a href="/about">About</a>) }
get("/about") { "<h1>About</h1>" }
get("/account") { redirect "/login" }
get("/login") { "<h1>Sign in</h1>" }
