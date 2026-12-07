<?php
// The lab's one account.
const LAB_USER = 'alice';
const LAB_PASSWORD = 'Lab-Password-1';

function login_form(string $method, string $action, string $error = ''): void {
    $m = $method === '' ? '' : " method=\"$method\"";
    echo "<html><body><h1>Sign in</h1>$error<form$m action=\"$action\">" .
        '<input name="user" placeholder="Username"> <input type="password" name="password" placeholder="Password"> ' .
        '<button type="submit">Sign in</button></form></body></html>';
}

function signed_in(): void {
    session_start();
    $_SESSION['user'] = LAB_USER;
}
