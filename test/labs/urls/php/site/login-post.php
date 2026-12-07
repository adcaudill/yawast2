<?php
require 'auth.php';
if (isset($_POST['user'])) {
    if ($_POST['user'] === LAB_USER && ($_POST['password'] ?? '') === LAB_PASSWORD) {
        signed_in();
        echo '<html><body><h1>Welcome, alice</h1><a href="/">Home</a></body></html>';
        exit;
    }
    login_form('post', 'login-post.php', '<p>Wrong username or password.</p>');
    exit;
}
login_form('post', 'login-post.php');
