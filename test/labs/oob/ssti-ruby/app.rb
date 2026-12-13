# Blind template injection: the name goes into an ERB template's source,
# rendered for an email nothing shows. Vulnerable on purpose.
require 'sinatra'
require 'erb'
set :bind, '0.0.0.0'
set :port, 4567
set :server, 'webrick'
THANKS = "<p>Thanks, we'll email you.</p>"
get '/' do
  '<ul><li><a href="/erb?name=Alice">ERB</a></li><li><a href="/safe/erb?name=Alice">ERB (safe)</a></li></ul>'
end
get '/erb' do
  begin
    ERB.new('Hello ' + (params['name'] || 'Alice')).result(binding)
  rescue Exception
  end
  THANKS
end
get '/safe/erb' do
  n = params['name'] || 'Alice'
  ERB.new('Hello <%= n %>').result(binding)
  THANKS
end
