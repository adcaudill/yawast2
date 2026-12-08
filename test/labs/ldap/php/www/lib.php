<?php
// The lab's LDAP helpers. $safe escapes values with ldap_escape (the
// /safe/ twin); otherwise they're concatenated into the filter.
function conn() {
    $c = ldap_connect('ldap://openldap:389');
    ldap_set_option($c, LDAP_OPT_PROTOCOL_VERSION, 3);
    ldap_bind($c, 'cn=admin,dc=example,dc=org', 'admin-lab-password');
    return $c;
}
function v($s, $safe) { return $safe ? ldap_escape($s, '', LDAP_ESCAPE_FILTER) : $s; }
function page($title, $body) {
    $h = htmlspecialchars($title);
    echo "<!doctype html><html><head><title>$h</title></head><body><h1>$h</h1>$body<p><a href=\"index.php\">Home</a></p></body></html>";
}
