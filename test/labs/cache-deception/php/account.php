<?php
session_start(); // sends Cache-Control: no-store, no-cache, must-revalidate
$_SESSION['visitor'] ??= 'visitor-' . bin2hex(random_bytes(3));
?><!doctype html><title>Account</title><link rel="stylesheet" href="/static/app.css">
<h1>Your account</h1><p>Signed in as <?= htmlspecialchars($_SESSION['visitor']) ?></p><p>Card ending 4242, balance $1,234.56</p>
