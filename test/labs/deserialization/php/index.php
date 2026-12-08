<?php
// A cart cookie: unserialize() (the flaw).
$cart = ['owner' => 'alice', 'items' => ['widget', 'gadget']];
if (!isset($_COOKIE['cart'])) {
    setcookie('cart', base64_encode(serialize($cart)), ['path' => '/']);
} else {
    $cart = @unserialize(base64_decode($_COOKIE['cart']));
    if (!is_array($cart)) { http_response_code(500); exit('Something went wrong'); }
}
?><html><body><h1>Cart</h1><p>Cart of <?= htmlspecialchars($cart['owner']) ?>: <?= count($cart['items']) ?> items</p><a href="/safe/">safe</a></body></html>
