<?php
// Posts the password, then redirects to a page with it in the URL, as some
// legacy "remember me" and single sign-on hand-offs do.
require 'auth.php';
if (isset($_POST['user'])) {
    if ($_POST['user'] === LAB_USER && ($_POST['password'] ?? '') === LAB_PASSWORD) {
        signed_in();
        header('Location: welcome.php?' . http_build_query(['user' => $_POST['user'], 'password' => $_POST['password']]));
        exit;
    }
    login_form('post', 'login-redirect.php', '<p>Wrong username or password.</p>');
    exit;
}
login_form('post', 'login-redirect.php');
