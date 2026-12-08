<?php require_once __DIR__.'/lib.php'; $safe = $safe ?? false;
// A people search: substrings of the name or mail; errors are shown.
$q = $_GET['q'] ?? '';
$c = conn();
$filter = '(&(objectClass=inetOrgPerson)(|(cn=*' . v($q, $safe) . '*)(mail=*' . v($q, $safe) . '*)))';
$r = @ldap_search($c, 'ou=people,dc=example,dc=org', $filter, ['cn', 'mail', 'title']);
if ($r === false) {
    page('People search', '<p class="error">Search failed: ' . htmlspecialchars(ldap_error($c)) . '</p>');
    exit;
}
$rows = '';
foreach (ldap_get_entries($c, $r) as $k => $e) {
    if ($k === 'count') continue;
    $rows .= '<li>' . htmlspecialchars($e['cn'][0]) . ' &lt;' . htmlspecialchars($e['mail'][0]) . '&gt;, ' . htmlspecialchars($e['title'][0]) . '</li>';
}
page('People search', '<form><input name="q" value="' . htmlspecialchars($q) . '"><button>Search</button></form>'
  . ($rows ? "<ul>$rows</ul>" : '<p>Nobody matches.</p>'));
