<?php
require 'auth.php';
if (isset($_GET['user'])) {
    if ($_GET['user'] === LAB_USER && ($_GET['password'] ?? '') === LAB_PASSWORD) {
        signed_in();
        echo '<html><body><h1>Welcome, alice</h1><a href="/">Home</a></body></html>';
        exit;
    }
    login_form('', 'login-default.php', '<p>Wrong username or password.</p>');
    exit;
}
login_form('', 'login-default.php');
