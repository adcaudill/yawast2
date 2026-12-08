vcl 4.1;
# Varnish storing everything under /static/ (matched on the URL as it came),
# cookies or not, for an hour: a common rule for assets.
backend default { .host = "flask-web"; .port = "80"; }
sub vcl_recv {
    if (req.url ~ "^/static/") {
        return (hash);
    }
}
sub vcl_backend_response {
    if (bereq.url ~ "^/static/") {
        unset beresp.http.Set-Cookie;
        set beresp.ttl = 1h;
        set beresp.uncacheable = false;
        return (deliver);
    }
}
sub vcl_deliver {
    if (obj.hits > 0) {
        set resp.http.X-Cache = "HIT";
    } else {
        set resp.http.X-Cache = "MISS";
    }
}
