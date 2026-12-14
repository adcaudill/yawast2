<?php
// Logs to the browser with ChromePhp and FirePHP, as a developer left it.
require __DIR__ . '/vendor/autoload.php';
ob_start();
$user = ['id' => 42, 'email' => 'alice@example.com'];
ChromePhp::log('Loaded user', $user);
ChromePhp::warn('Slow query: SELECT * FROM orders WHERE user_id = 42 (812 ms)');
$firephp = FirePHP::getInstance(true);
$firephp->log($user, 'Loaded user');
$firephp->info('DB host: db.internal:5432');
echo '<html><head><title>Account</title></head><body><h1>Account</h1></body></html>';
