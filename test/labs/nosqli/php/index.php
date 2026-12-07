<?php
// A deliberately injectable PHP application over a real MongoDB, with the
// mongodb extension's driver. PHP parses name[$ne]=x into an array, which
// becomes a query operator. Run it only in the lab's network, on 127.0.0.1.
$m = new MongoDB\Driver\Manager("mongodb://mongo:27017");
$ns = "labphp";

function q($m, $coll, $filter) {
    global $ns;
    return $m->executeQuery("$ns.$coll", new MongoDB\Driver\Query($filter))->toArray();
}

function ready($m) {
    global $ns;
    $w = new MongoDB\Driver\BulkWrite();
    $w->delete([]);
    foreach (["alpha", "beta", "gamma"] as $n) $w->insert(["name" => $n]);
    $m->executeBulkWrite("$ns.items", $w);
    $u = new MongoDB\Driver\BulkWrite();
    $u->delete([]);
    $u->insert(["username" => "admin", "password" => "S3cret-" . random_int(0, 1000000000)]);
    $m->executeBulkWrite("$ns.users", $u);
}

function page($title, $body) {
    $t = htmlspecialchars($title);
    return "<!doctype html><html><head><title>$t</title></head><body><h1>$t</h1>$body</body></html>";
}

$path = parse_url($_SERVER["REQUEST_URI"], PHP_URL_PATH);
$contexts = ["find", "login", "where"];
$modes = ["error", "json", "generic", "blind"];

if ($path === "/php/ready") {
    try { ready($m); echo "ready"; } catch (Throwable $e) { http_response_code(503); echo $e->getMessage(); }
    return;
}
if ($path === "/php/") {
    $links = ""; $forms = "";
    foreach ($contexts as $c) foreach (array_merge($modes, ["safe"]) as $mo) {
        if ($c === "login") {
            $forms .= "<form method=\"post\" action=\"/php/login/$mo\"><input name=\"username\" value=\"guest\"><input type=\"password\" name=\"password\" value=\"guest\"><button>Sign in ($mo)</button></form>";
        } else {
            $links .= "<li><a href=\"/php/$c/$mo?name=alpha\">$c / $mo</a></li>";
        }
    }
    echo page("PHP lab", "<ul>$links</ul>$forms");
    return;
}
if (!preg_match('#^/php/(find|login|where)/(error|json|generic|blind|safe)$#', $path, $mm)) {
    http_response_code(404);
    return;
}
[$_, $ctx, $mode] = $mm;
$safe = $mode === "safe";
if ($safe) $mode = "generic";
$in = array_merge($_GET, $_POST);
$v = $in[$ctx === "login" ? "username" : "name"] ?? "";
$pw = $in["password"] ?? "";
if ($safe) { $v = is_array($v) ? "" : (string)$v; $pw = is_array($pw) ? "" : (string)$pw; }
if ($safe && $ctx === "where" && !ctype_alnum($v)) $v = ""; // still JavaScript once concatenated into $where
$title = "PHP: $ctx ($mode)";
try {
    if ($ctx === "find") {
        $rows = array_map(fn($r) => $r->name, q($m, "items", ["name" => $v]));
    } elseif ($ctx === "login") {
        $u = q($m, "users", ["username" => $v, "password" => $pw]);
        $rows = $u ? ["Welcome, " . $u[0]->username] : [];
    } else {
        $rows = array_map(fn($r) => $r->name, q($m, "items", ['$where' => "this.name == '" . (is_array($v) ? "" : $v) . "'"]));
    }
} catch (Throwable $e) {
    if ($mode === "error") { http_response_code(500); echo page($title, "<p class=\"error\">Database error: " . htmlspecialchars($e->getMessage()) . "</p>"); return; }
    if ($mode === "json") { http_response_code(500); header("Content-Type: application/json"); echo json_encode(["error" => $e->getMessage()]); return; }
    if ($mode === "blind") { echo page($title, "<p>Thank you.</p>"); return; }
    http_response_code(500); echo page($title, "<p>An error occurred.</p>"); return;
}
if ($mode === "blind") { echo page($title, "<p>Thank you.</p>"); return; }
if ($mode === "json") { header("Content-Type: application/json"); echo json_encode(["items" => $rows]); return; }
if ($ctx === "login") { echo page($title, $rows ? "<p>" . htmlspecialchars($rows[0]) . "</p>" : "<p>Invalid username or password.</p>"); return; }
echo page($title, "<ul>" . implode("", array_map(fn($r) => "<li>" . htmlspecialchars($r) . "</li>", $rows)) . "</ul><p>" . count($rows) . " items</p>");
