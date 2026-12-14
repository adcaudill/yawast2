<?php
// A shop page that fetches today's exchange rates with Guzzle 6.2.0, which
// takes HTTP_PROXY (under FastCGI, the request's Proxy header) as its proxy.
require __DIR__ . '/vendor/autoload.php';
$rates = 'unavailable';
try {
    $res = (new GuzzleHttp\Client(['timeout' => 3]))->get('http://example.com/rates');
    $rates = 'updated (' . $res->getStatusCode() . ')';
} catch (Exception $e) {
}
echo '<html><head><title>Acme Shop</title></head><body><h1>Acme Shop</h1><p>Exchange rates: ' . htmlspecialchars($rates) . '</p></body></html>';
