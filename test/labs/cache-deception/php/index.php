<?php
// PHP on Apache: account.php also answers /account.php/anything (PATH_INFO,
// on by default for PHP), the original web cache deception (Omer Gil, 2017).
session_start();
$_SESSION['visitor'] ??= 'visitor-' . bin2hex(random_bytes(3));
?><!doctype html><title>Shop</title><link rel="stylesheet" href="/static/app.css">
<h1>Shop</h1><a href="/account.php">Your account</a>
