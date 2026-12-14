# A Sinatra app with rack-mini-profiler, in development mode: it profiles
# every request and allows anyone to see the results.
require "sinatra"
require "rack-mini-profiler"
Rack::MiniProfiler.config.authorization_mode = :allow_all
use Rack::MiniProfiler
set :bind, "0.0.0.0"
set :port, 4567
get "/" do
  "<html><head><title>Shop</title></head><body><h1>Shop</h1></body></html>"
end
