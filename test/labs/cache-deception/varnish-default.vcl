vcl 4.1;
# Varnish's built-in logic only: requests with cookies aren't cached.
backend default { .host = "php"; .port = "80"; }
