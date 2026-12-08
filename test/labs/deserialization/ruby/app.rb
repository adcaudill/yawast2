# A preferences cookie: Marshal (/, the flaw).
require "sinatra"
require "base64"
set :bind, "0.0.0.0"
set :port, 8000
set :environment, :production
PREFS = { "name" => "alice", "theme" => "dark" }.freeze
get "/" do
  raw = request.cookies["prefs"]
  if raw.nil?
    response.set_cookie("prefs", value: Base64.strict_encode64(Marshal.dump(PREFS)), path: "/")
    prefs = PREFS
  else
    begin
      prefs = Marshal.load(Base64.decode64(raw))
    rescue StandardError
      halt 500, "Something went wrong"
    end
  end
  "<html><body><h1>Preferences</h1><p>Welcome back, #{Rack::Utils.escape_html(prefs['name'])}!</p></body></html>"
end
