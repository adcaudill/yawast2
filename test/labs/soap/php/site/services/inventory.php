<?php
// PHP's SoapServer with a document/literal WSDL. GetItem builds its SQL
// from the id (injectable); GetItemSafe binds it.
if (isset($_GET['wsdl'])) { header('Content-Type: text/xml'); readfile('/opt/inventory.wsdl'); exit; }
if ($_SERVER['REQUEST_METHOD'] !== 'POST') { echo '<p>Inventory service. <a href="?wsdl">WSDL</a></p>'; exit; }
$db = new PDO('sqlite::memory:');
$db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$db->exec("CREATE TABLE items (id INTEGER, name TEXT); INSERT INTO items VALUES (1, 'widget'), (2, 'gadget');");
class Inventory {
  public function __construct(private PDO $db) {}
  public function GetItem($p) {
    $row = $this->db->query("SELECT name FROM items WHERE id = '" . $p->id . "'")->fetch();
    return ['name' => $row ? $row['name'] : 'none'];
  }
  public function GetItemSafe($p) {
    $st = $this->db->prepare('SELECT name FROM items WHERE id = ?'); $st->execute([$p->id]); $row = $st->fetch();
    return ['name' => $row ? $row['name'] : 'none'];
  }
}
$server = new SoapServer('/opt/inventory.wsdl', ['cache_wsdl' => WSDL_CACHE_NONE]);
$server->setObject(new Inventory($db));
try { $server->handle(); } catch (Throwable $e) { $server->fault('Server', $e->getMessage()); }
