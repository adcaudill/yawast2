require "sinatra"
require "erb"
set :bind, "0.0.0.0"
set :environment, :production
set :server, :puma

get("/") { '<html><body><ul><li><a href="/calc?expr=6*7">Calculator</a></li><li><a href="/greet?name=friend">Greeting</a></li><li><a href="/label?name=friend">Label</a></li><li><a href="/errors?name=friend">Save</a></li><li><a href="/blind?name=friend">Track</a></li><li><a href="/silent?name=friend">Log</a></li><li><a href="/safe?name=friend">Safe</a></li></ul></body></html>' }
get("/calc") { "<p>Result: #{eval(params["expr"] || "0")}</p>" }
get("/greet") { "<p>#{eval("'Hello, " + (params["name"] || "") + "'")}</p>" }
get("/label") { "<p>#{eval('"Label: ' + (params["name"] || "") + '"')}</p>" }
get "/errors" do
  begin
    eval("saved = '" + (params["name"] || "") + "'")
    "<p>Saved.</p>"
  rescue SyntaxError, StandardError => e # shown, as many apps do
    status 500
    "<p>Error: #{ERB::Util.html_escape(e.message)}</p>"
  end
end
get "/blind" do
  begin
    eval("event = '" + (params["name"] || "") + "'")
    "<p>Thanks.</p>"
  rescue SyntaxError, StandardError
    status 500
    "<p>Something went wrong.</p>"
  end
end
get "/silent" do
  begin
    eval("entry = '" + (params["name"] || "") + "'")
  rescue SyntaxError, StandardError
  end
  "<p>Logged.</p>"
end
get("/safe") { "<p>Hello, #{ERB::Util.html_escape(params["name"] || "")}</p>" }
