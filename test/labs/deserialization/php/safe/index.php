<?php
// The same cart as JSON with an HMAC.
$key = 'lab-secret-not-real';
$cart = ['owner' => 'alice', 'items' => ['widget', 'gadget']];
if (!isset($_COOKIE['cart_safe'])) {
    $json = json_encode($cart);
    setcookie('cart_safe', base64_encode($json) . '.' . hash_hmac('sha256', $json, $key), ['path' => '/safe/']);
} else {
    [$b64, $mac] = explode('.', $_COOKIE['cart_safe'], 2) + [null, null];
    $json = base64_decode((string)$b64);
    if (!hash_equals(hash_hmac('sha256', $json, $key), (string)$mac)) { http_response_code(500); exit('Something went wrong'); }
    $cart = json_decode($json, true);
}
?><html><body><h1>Cart</h1><p>Cart of <?= htmlspecialchars($cart['owner']) ?>: <?= count($cart['items']) ?> items</p></body></html>
