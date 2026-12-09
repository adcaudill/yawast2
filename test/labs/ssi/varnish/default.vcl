vcl 4.1;
# A cache in front of the application, processing ESI in its responses.
backend app { .host = "app"; .port = "8000"; }
sub vcl_backend_response {
    set beresp.do_esi = true;
}
