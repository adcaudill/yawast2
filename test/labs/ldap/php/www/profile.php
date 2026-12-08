<?php require_once __DIR__.'/lib.php'; $safe = $safe ?? false;
// A profile by uid: a bare (uid=...) filter; errors are hidden.
$uid = $_GET['uid'] ?? '';
$c = conn();
$r = @ldap_search($c, 'ou=people,dc=example,dc=org', '(uid=' . v($uid, $safe) . ')', ['cn', 'mail', 'telephoneNumber']);
$e = $r ? ldap_get_entries($c, $r) : ['count' => 0];
if ($e['count'] < 1) {
    page('Profile', '<p>No such person.</p>');
    exit;
}
page('Profile', '<p>' . htmlspecialchars($e[0]['cn'][0]) . '<br>' . htmlspecialchars($e[0]['mail'][0]) . '<br>'
  . htmlspecialchars($e[0]['telephonenumber'][0]) . '</p>');
