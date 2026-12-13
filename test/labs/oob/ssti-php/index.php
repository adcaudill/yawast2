<?php
// Blind template injection: the name goes into a template's source,
// rendered for an email nothing shows. Vulnerable on purpose.
require __DIR__ . '/vendor/autoload.php';
$name = $_GET['name'] ?? 'Alice';
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$thanks = "<p>Thanks, we'll email you.</p>";
try {
    switch ($path) {
    case '/twig':
        $twig = new \Twig\Environment(new \Twig\Loader\ArrayLoader(['t' => 'Hello ' . $name]));
        $twig->render('t');
        break;
    case '/smarty':
        $s = new \Smarty\Smarty();
        $s->setCompileDir('/tmp/smarty');
        $s->fetch('string:Hello ' . $name);
        break;
    case '/safe/twig':
        $twig = new \Twig\Environment(new \Twig\Loader\ArrayLoader(['t' => 'Hello {{ name }}']));
        $twig->render('t', ['name' => $name]);
        break;
    default:
        echo '<ul><li><a href="/twig?name=Alice">Twig</a></li><li><a href="/smarty?name=Alice">Smarty</a></li>'
            . '<li><a href="/safe/twig?name=Alice">Twig (safe)</a></li></ul>';
        exit;
    }
} catch (\Throwable $e) {
}
echo $thanks;
