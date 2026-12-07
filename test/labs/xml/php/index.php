<?php
// A deliberately injectable PHP application over libxml2 and libxslt (DOM,
// DOMXPath, XSLTProcessor), for validating yawast's XML checks. Run it only
// in the lab's network, on 127.0.0.1.
const STYLESHEET = '<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:output method="text"/><xsl:template match="/">%s</xsl:template></xsl:stylesheet>';
const USERS = '<users><user><name>alice</name><email>alice@example.com</email></user><user><name>bob</name><email>bob@example.com</email></user></users>';
$SAMPLE_XSL = sprintf(STYLESHEET, 'Hello, <xsl:value-of select="/doc/name"/>');

function page($title, $body, $status = 200) {
    http_response_code($status);
    $t = htmlspecialchars($title);
    echo "<!doctype html><html><head><title>$t</title></head><body><h1>$t</h1>$body</body></html>";
}

// PHP reports XML problems as warnings: turn them into exceptions, with
// libxml's message, as applications with an error handler do.
set_error_handler(function ($no, $msg) { throw new ErrorException($msg, 0, $no); });

function load($xml) {
    $d = new DOMDocument();
    $d->loadXML($xml);
    return $d;
}

function xq($s) {
    if (strpos($s, "'") === false) return "'$s'";
    if (strpos($s, '"') === false) return "\"$s\"";
    return "concat('" . str_replace("'", "', \"'\", '", $s) . "')";
}

$cases = [
    "xpath" => ["name", "alice", function ($v, $safe) {
        $x = new DOMXPath(load(USERS));
        $q = $safe ? "//user[name=" . xq($v) . "]/email" : "//user[name='$v']/email";
        $out = [];
        foreach ($x->query($q) as $n) $out[] = $n->textContent;
        return $out;
    }],
    "xmlinj" => ["note", "hello", function ($v, $safe) {
        $d = load("<order><note>" . ($safe ? htmlspecialchars($v, ENT_XML1) : $v) . "</note></order>");
        return [$d->getElementsByTagName("note")->item(0)->textContent];
    }],
    "xinclude" => ["note", "hello", function ($v, $safe) {
        $d = load('<order xmlns:xi="http://www.w3.org/2001/XInclude"><note>' . ($safe ? htmlspecialchars($v, ENT_XML1) : $v) . "</note></order>");
        $d->xinclude();
        return [$d->getElementsByTagName("note")->item(0)->textContent];
    }],
    "xslt" => ["greeting", "friend", function ($v, $safe) {
        $p = new XSLTProcessor();
        $p->importStylesheet(load(sprintf(STYLESHEET, "Hello, " . ($safe ? htmlspecialchars($v, ENT_XML1) : $v))));
        return [$p->transformToXml(load("<doc><name>guest</name></doc>"))];
    }],
    "xsltdoc" => ["xsl", $SAMPLE_XSL, function ($v, $safe) use ($SAMPLE_XSL) {
        $p = new XSLTProcessor();
        $p->importStylesheet(load($safe ? $SAMPLE_XSL : $v));
        return [$p->transformToXml(load("<doc><name>guest</name></doc>"))];
    }],
];
$modes = ["error", "errors", "generic", "safe"];
$path = parse_url($_SERVER["REQUEST_URI"], PHP_URL_PATH);

if ($path === "/php/ready") { echo "ready"; return; }
if ($path === "/php/openapi.json") {
    header("Content-Type: application/json");
    $paths = [];
    foreach ($modes as $m) {
        $paths["/xxe/$m"] = ["post" => ["operationId" => "xxe-$m", "summary" => "Order",
            "requestBody" => ["required" => true, "content" => ["application/xml" => ["schema" => ["type" => "object",
                "xml" => ["name" => "order"], "properties" => ["item" => ["type" => "string", "example" => "widget"]]]]]],
            "responses" => ["200" => ["description" => "Order"]]]];
    }
    echo json_encode(["openapi" => "3.0.3", "info" => ["title" => "PHP XML lab", "version" => "1"], "servers" => [["url" => "/php"]], "paths" => $paths]);
    return;
}
if ($path === "/php/") {
    $links = ""; $forms = "";
    foreach ($cases as $c => [$name, $default, $_]) foreach ($modes as $m) {
        if ($c === "xsltdoc") $forms .= "<form method=\"post\" action=\"/php/$c/$m\"><textarea name=\"xsl\">" . htmlspecialchars($default) . "</textarea><button>Transform ($m)</button></form>";
        else $links .= "<li><a href=\"/php/$c/$m?$name=$default\">$c / $m</a></li>";
    }
    page("PHP XML lab", "<ul>$links</ul>$forms<p><a href=\"/php/openapi.json\">API</a></p>");
    return;
}
if (!preg_match('#^/php/(xpath|xmlinj|xinclude|xslt|xsltdoc|xxe)/(error|errors|generic|safe)$#', $path, $mm)) { http_response_code(404); return; }
[$_, $case, $mode] = $mm;
$safe = $mode === "safe";
$title = "PHP: $case ($mode)";
try {
    if ($case === "xxe") {
        $d = new DOMDocument();
        // LIBXML_NOENT substitutes entities, external ones included.
        $d->loadXML(file_get_contents("php://input"), $safe ? 0 : LIBXML_NOENT | LIBXML_DTDLOAD);
        $rows = [$d->textContent];
    } else {
        [$name, $default, $fn] = $cases[$case];
        $v = $_REQUEST[$name] ?? $default;
        $rows = $fn($v, $safe);
    }
} catch (Throwable $e) {
    if ($mode === "error" || $mode === "errors") { page($title, "<pre>" . htmlspecialchars(get_class($e) . ": " . $e->getMessage()) . "</pre>", 500); return; }
    page($title, "<p>An error occurred.</p>", 500); return;
}
if ($mode === "errors") { page($title, "<p>Saved.</p>"); return; }
page($title, "<ul>" . implode("", array_map(fn($r) => "<li>" . htmlspecialchars($r) . "</li>", $rows)) . "</ul>");
