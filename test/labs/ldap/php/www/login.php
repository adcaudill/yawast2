<?php require_once __DIR__.'/lib.php'; $safe = $safe ?? false;
// Sign in: find the account, then bind as it. The message says which step
// failed; errors get a message of their own.
$msg = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $u = $_POST['username'] ?? '';
    $p = $_POST['password'] ?? '';
    $c = conn();
    $r = @ldap_search($c, 'ou=people,dc=example,dc=org', '(&(objectClass=person)(uid=' . v($u, $safe) . '))', ['dn']);
    if ($r === false) {
        $msg = 'Sign-in is unavailable right now.';
    } else {
        $e = ldap_get_entries($c, $r);
        if ($e['count'] < 1) {
            $msg = 'There is no account with that username.';
        } elseif ($p === '' || !@ldap_bind($c, $e[0]['dn'], $p)) {
            $msg = 'The password is incorrect.';
        } else {
            $msg = 'Welcome back!';
        }
    }
}
page('Sign in', '<p>' . htmlspecialchars($msg) . '</p><form method="post"><input name="username"> <input type="password" name="password"> <button>Sign in</button></form>');
