vcl 4.1;
# Varnish answering some paths itself (vcl_synth): a redirect for /old, and
# a 404 for /blocked. Everything else goes to nginx.
backend default { .host = "web"; .port = "80"; }
sub vcl_recv {
    if (req.url ~ "^/old") {
        return (synth(301, "Moved"));
    }
    if (req.url ~ "^/blocked") {
        return (synth(404, "Not Found"));
    }
}
sub vcl_synth {
    if (resp.status == 301) {
        set resp.http.Location = "/docs/";
    }
}
