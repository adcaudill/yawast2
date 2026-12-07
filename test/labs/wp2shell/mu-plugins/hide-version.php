<?php
/*
 * Plugin Name: Hide the version
 * Description: No generator tag or feed generator, and no ver= on core
 * scripts and styles (wp-login.php's included).
 */
remove_action('wp_head', 'wp_generator');
add_filter('the_generator', '__return_empty_string');
$strip = function ($src) { return is_string($src) ? remove_query_arg('ver', $src) : $src; };
add_filter('style_loader_src', $strip, 9999);
add_filter('script_loader_src', $strip, 9999);
