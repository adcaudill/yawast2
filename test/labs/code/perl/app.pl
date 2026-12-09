use Mojolicious::Lite -signatures;

get '/' => sub ($c) { $c->render(text => '<html><body><ul><li><a href="/calc?expr=6*7">Calculator</a></li><li><a href="/greet?name=friend">Greeting</a></li><li><a href="/label?name=friend">Label</a></li><li><a href="/errors?name=friend">Save</a></li><li><a href="/blind?name=friend">Track</a></li><li><a href="/silent?name=friend">Log</a></li><li><a href="/safe?name=friend">Safe</a></li></ul></body></html>', format => 'html') };
get '/calc' => sub ($c) { my $r = eval($c->param('expr') // '0'); $c->render(text => "<p>Result: $r</p>", format => 'html') };
get '/greet' => sub ($c) { my $r = eval("'Hello, " . ($c->param('name') // '') . "'"); $c->render(text => "<p>$r</p>", format => 'html') };
get '/label' => sub ($c) { my $r = eval('"Label: ' . ($c->param('name') // '') . '"'); $c->render(text => "<p>$r</p>", format => 'html') };
get '/errors' => sub ($c) {
    eval("my \$saved = '" . ($c->param('name') // '') . "'; 1");
    return $c->render(text => '<p>Error: ' . Mojo::Util::xml_escape($@) . '</p>', format => 'html', status => 500) if $@; # shown, as many apps do
    $c->render(text => '<p>Saved.</p>', format => 'html');
};
get '/blind' => sub ($c) {
    eval("my \$event = '" . ($c->param('name') // '') . "'; 1");
    return $c->render(text => '<p>Something went wrong.</p>', format => 'html', status => 500) if $@;
    $c->render(text => '<p>Thanks.</p>', format => 'html');
};
get '/silent' => sub ($c) {
    eval("my \$entry = '" . ($c->param('name') // '') . "'; 1");
    $c->render(text => '<p>Logged.</p>', format => 'html');
};
get '/safe' => sub ($c) { $c->render(text => '<p>Hello, ' . Mojo::Util::xml_escape($c->param('name') // '') . '</p>', format => 'html') };
app->start;
