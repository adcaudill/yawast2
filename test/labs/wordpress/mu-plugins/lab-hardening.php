<?php
/*
 * Plugin Name: Lab hardening
 * Description: What a hardened site does: no generator, users endpoints
 * and author archives closed to visitors, no X-Pingback, XML-RPC off, one
 * sign-in error for every failure.
 */
remove_action('wp_head', 'wp_generator');
add_filter('the_generator', '__return_empty_string');
add_filter('rest_endpoints', function ($endpoints) {
    if (!is_user_logged_in()) {
        unset($endpoints['/wp/v2/users'], $endpoints['/wp/v2/users/(?P<id>[\d]+)']);
    }
    return $endpoints;
});
add_filter('wp_headers', function ($headers) {
    unset($headers['X-Pingback']);
    return $headers;
});
add_filter('xmlrpc_enabled', '__return_false');
// Author archives by number (?author=1) redirect home for visitors.
add_action('template_redirect', function () {
    if (!is_user_logged_in() && isset($_GET['author'])) {
        wp_safe_redirect(home_url('/'), 301);
        exit;
    }
}, 1); // before redirect_canonical sends ?author=1 to the archive
// One sign-in error, whether or not the account exists.
add_filter('login_errors', function () {
    return '<strong>Error:</strong> The username or password is incorrect.';
});
