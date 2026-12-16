vcl 4.1;
# Every request passed to the back end (none cached), on connections
# Varnish keeps open and reuses.
backend default { .host = "app"; .port = "80"; }
sub vcl_recv { return (pass); }
