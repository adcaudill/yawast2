<?php
// The variant comes from the including file's name (angular18.php, ...);
// ?name= is reflected HTML-escaped.
$v = basename($_SERVER['SCRIPT_NAME'], '.php');
$name = htmlspecialchars($_GET['name'] ?? 'friend', ENT_QUOTES);
$pages = [
  'angular18'      => ['js' => 'angular-1.8.3.min.js', 'body' => "<div ng-app><p>Hello, $name</p></div>"],
  'angular15'      => ['js' => 'angular-1.5.8.min.js', 'body' => "<div ng-app><p>Hello, $name</p></div>"],
  'angular-nonbind'=> ['js' => 'angular-1.8.3.min.js', 'body' => "<div ng-app><p ng-non-bindable>Hello, $name</p></div>"],
  'angular-outside'=> ['js' => 'angular-1.8.3.min.js', 'body' => "<p>Hello, $name</p><div ng-app><p>{{ 'app' }}</p></div>"],
  'vue2'           => ['js' => 'vue-2.7.16.min.js', 'body' => "<div id=\"app\"><p>Hello, $name</p></div>", 'boot' => "new Vue({el: '#app'});"],
  'vue3'           => ['js' => 'vue-3.5.13.min.js', 'body' => "<div id=\"app\"><p>Hello, $name</p></div>", 'boot' => "Vue.createApp({}).mount('#app');"],
  'vue3-vpre'      => ['js' => 'vue-3.5.13.min.js', 'body' => "<div id=\"app\"><p v-pre>Hello, $name</p></div>", 'boot' => "Vue.createApp({}).mount('#app');"],
  'none'           => ['js' => '', 'body' => "<p>Hello, $name</p>"],
];
$p = $pages[$v] ?? $pages['none'];
?><!doctype html><html><head><title>CSTI lab: <?= htmlspecialchars($v) ?></title>
<?php if ($p['js']): ?><script src="/js/<?= $p['js'] ?>"></script><?php endif ?>
</head><body><?= $p['body'] ?>
<?php if (!empty($p['boot'])): ?><script><?= $p['boot'] ?></script><?php endif ?>
</body></html>
