<?php
declare(strict_types=1);

require_once "connection.php";
session_start();

/* =============================================================================
   0) HARDEN SESSION + DB
============================================================================= */
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
if (isset($con) && $con instanceof mysqli) {
  $con->set_charset('utf8mb4');
}

if (!isset($_SESSION['__admin_init'])) {
  $_SESSION['__admin_init'] = true;
  session_regenerate_id(true);
}

/* =============================================================================
   1) AUTH GUARD
============================================================================= */
if (empty($_SESSION['admin_logged_in'])) {
  header("Location: login.php");
  exit;
}

/* =============================================================================
   2) CSRF + FLASH + HELPERS
============================================================================= */
if (empty($_SESSION['admin_csrf_token'])) {
  $_SESSION['admin_csrf_token'] = bin2hex(random_bytes(32));
}
$csrf = (string)$_SESSION['admin_csrf_token'];

$flash = (string)($_SESSION['flash'] ?? '');
unset($_SESSION['flash']);

function e($s): string { return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }

function pretty_date($dt): string {
  if (!$dt) return '';
  try { return (new DateTime((string)$dt))->format('M j, Y • g:i A'); }
  catch (Throwable $e) { return (string)$dt; }
}

function csrf_ok(string $token, string $csrf): bool {
  return $token !== '' && hash_equals($csrf, $token);
}

/**
 * Robust column check (works on different schemas)
 */
function column_exists(mysqli $con, string $table, string $column): bool {
  static $dbName = null;
  static $cache = [];

  $key = $table . '.' . $column;
  if (isset($cache[$key])) return (bool)$cache[$key];

  if ($dbName === null) {
    $res = $con->query("SELECT DATABASE() AS db");
    $row = $res ? $res->fetch_assoc() : null;
    $dbName = (string)($row['db'] ?? '');
  }
  if ($dbName === '') return $cache[$key] = false;

  $sql = "SELECT 1
          FROM information_schema.COLUMNS
          WHERE TABLE_SCHEMA = ?
            AND TABLE_NAME = ?
            AND COLUMN_NAME = ?
          LIMIT 1";
  $stmt = $con->prepare($sql);
  $stmt->bind_param("sss", $dbName, $table, $column);
  $stmt->execute();
  $ok = (bool)$stmt->get_result()->fetch_assoc();
  $stmt->close();

  return $cache[$key] = $ok;
}

/* =============================================================================
   2.1) PAYMENT NORMALIZATION (KHALTI -> BANK) + PAYMENT REF EXTRACT
============================================================================= */
function normalize_payment(string $pm): string {
  $p = strtoupper(trim($pm));
  if ($p === 'KHALTI') return 'BANK'; // legacy
  return $p;
}

function extract_payment_ref(string $notes): string {
  if (preg_match('/Payment\s*Ref:\s*([A-Za-z0-9_-]{3,50})/i', $notes, $m)) {
    return (string)$m[1];
  }
  return '';
}

/* =============================================================================
   2.2) STATUS META + PAYMENT META
============================================================================= */
function status_meta($status): array {
  $s = strtoupper(trim((string)$status));
  return match($s){
    'PENDING'    => ['label'=>'Pending',    'cls'=>'pending',    'icon'=>'fa-hourglass-half'],
    'PAID'       => ['label'=>'Paid',       'cls'=>'paid',       'icon'=>'fa-circle-check'],
    'PROCESSING' => ['label'=>'Processing', 'cls'=>'processing', 'icon'=>'fa-gears'],
    'SHIPPED'    => ['label'=>'Shipped',    'cls'=>'shipped',    'icon'=>'fa-truck-fast'],
    'DELIVERED'  => ['label'=>'Delivered',  'cls'=>'delivered',  'icon'=>'fa-box-open'],
    'CANCELLED'  => ['label'=>'Cancelled',  'cls'=>'cancelled',  'icon'=>'fa-circle-xmark'],
    default      => ['label'=>($status ?: 'Unknown'),'cls'=>'unknown','icon'=>'fa-circle-info'],
  };
}

function payment_meta(string $pm): array {
  $p = normalize_payment($pm);
  return match($p){
    'COD'   => ['label'=>'COD',   'cls'=>'cod',   'icon'=>'fa-truck-fast'],
    'ESEWA' => ['label'=>'eSewa', 'cls'=>'esewa', 'icon'=>'fa-qrcode'],
    'BANK'  => ['label'=>'Bank',  'cls'=>'bank',  'icon'=>'fa-building-columns'],
    'CARD'  => ['label'=>'Card',  'cls'=>'card',  'icon'=>'fa-credit-card'],
    default => ['label'=>($p ?: '—'),'cls'=>'unknown','icon'=>'fa-circle-info'],
  };
}

/* =============================================================================
   2.3) SCHEMA DETECTION
============================================================================= */
$hasProductId  = column_exists($con, 'order_items', 'product_id');
$hasItemStatus = column_exists($con, 'order_items', 'status');

$allowedStatuses = ['PENDING','PROCESSING','SHIPPED','DELIVERED','CANCELLED','PAID'];
if (!$hasItemStatus) {
  // If your table doesn't have status column, keep UI safe.
  $allowedStatuses = ['PENDING'];
}

$NO_IMAGE = "uploads/no-image.png"; // make sure this exists

/* =============================================================================
   3) EXPORT CSV (item-wise) + Payment Ref
============================================================================= */
if (isset($_GET['export']) && $_GET['export'] === 'orders') {
  header('Content-Type: text/csv; charset=utf-8');
  header('Content-Disposition: attachment; filename="orders.csv"');

  $out = fopen('php://output', 'w');
  fputcsv($out, ['Order ID','Customer','Email','Phone','Address','Product','Qty','Unit','Line Total','Item Status','Payment','Payment Ref','Placed']);

  $statusSelect = $hasItemStatus ? "oi.status AS item_status" : "'PENDING' AS item_status";

  $res = $con->query("
    SELECT
      o.id AS order_id,
      o.full_name,
      COALESCE(o.email,'') AS email,
      o.phone,
      o.address,
      COALESCE(o.notes,'') AS notes,
      oi.product_name,
      oi.quantity,
      oi.unit_price,
      oi.line_total,
      $statusSelect,
      o.payment_method,
      o.created_at
    FROM orders o
    INNER JOIN order_items oi ON oi.order_id = o.id
    ORDER BY o.id DESC, oi.id ASC
  ");

  while ($r = $res->fetch_assoc()) {
    $payment = normalize_payment((string)($r['payment_method'] ?? ''));
    $ref = extract_payment_ref((string)($r['notes'] ?? ''));

    fputcsv($out, [
      $r['order_id'],
      $r['full_name'],
      $r['email'],
      $r['phone'],
      $r['address'],
      $r['product_name'],
      $r['quantity'],
      $r['unit_price'],
      $r['line_total'],
      $r['item_status'],
      $payment,
      $ref,
      $r['created_at'],
    ]);
  }
  fclose($out);
  exit;
}

/* =============================================================================
   4) DASHBOARD STATS (from order_items)
============================================================================= */
$stats = ['items'=>0, 'pending'=>0, 'revenue'=>0.0];

if ($hasItemStatus) {
  $qStats = $con->query("
    SELECT
      COUNT(*) AS items,
      SUM(CASE WHEN UPPER(status)='PENDING' THEN 1 ELSE 0 END) AS pending,
      COALESCE(SUM(line_total),0) AS revenue
    FROM order_items
  ");
  $row = $qStats->fetch_assoc();
  $stats['items']   = (int)($row['items'] ?? 0);
  $stats['pending'] = (int)($row['pending'] ?? 0);
  $stats['revenue'] = (float)($row['revenue'] ?? 0);
} else {
  $qStats = $con->query("
    SELECT
      COUNT(*) AS items,
      COALESCE(SUM(line_total),0) AS revenue
    FROM order_items
  ");
  $row = $qStats->fetch_assoc();
  $stats['items']   = (int)($row['items'] ?? 0);
  $stats['pending'] = (int)($row['items'] ?? 0);
  $stats['revenue'] = (float)($row['revenue'] ?? 0);
}

/* =============================================================================
   5) ACTIONS
   - Product delete (POST + CSRF)
   - Product edit load (GET)
   - Product save (POST + CSRF)
   - Update item status (POST + CSRF) [only if order_items.status exists]
   - Delete ordered item (POST + CSRF, only PENDING if status exists)
============================================================================= */

/* ----- 5.1 DELETE PRODUCT (POST + CSRF) ----- */
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['delete_product'])) {
  $token = (string)($_POST['csrf_token'] ?? '');
  if (!csrf_ok($token, $csrf)) {
    $_SESSION['flash'] = "Invalid request (CSRF).";
    header("Location: admin.php#products");
    exit;
  }

  $id = (int)($_POST['delete_id'] ?? 0);
  if ($id <= 0) {
    $_SESSION['flash'] = "Invalid product selected.";
    header("Location: admin.php#products");
    exit;
  }

  $stmt = $con->prepare("DELETE FROM products WHERE id = ?");
  $stmt->bind_param("i", $id);
  $stmt->execute();
  $stmt->close();

  $_SESSION['flash'] = "Product deleted successfully.";
  header("Location: admin.php#products");
  exit;
}

/* ----- 5.2 EDIT PRODUCT LOAD (GET) ----- */
$edit_product = null;
if (isset($_GET['edit_id'])) {
  $edit_id = (int)$_GET['edit_id'];
  $stmt = $con->prepare("SELECT * FROM products WHERE id = ? LIMIT 1");
  $stmt->bind_param("i", $edit_id);
  $stmt->execute();
  $edit_product = $stmt->get_result()->fetch_assoc();
  $stmt->close();

  if (!$edit_product) {
    $_SESSION['flash'] = "Product not found (cannot edit).";
    header("Location: admin.php#products");
    exit;
  }
}

/* ----- 5.3 SAVE PRODUCT (POST + CSRF) ----- */
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['save_product'])) {
  $token = (string)($_POST['csrf_token'] ?? '');
  if (!csrf_ok($token, $csrf)) {
    $_SESSION['flash'] = "Invalid request (CSRF).";
    header("Location: admin.php#add");
    exit;
  }

  $id        = trim((string)($_POST['id'] ?? ''));
  $name      = trim((string)($_POST['name'] ?? ''));
  $priceRaw  = trim((string)($_POST['price'] ?? ''));
  $price     = is_numeric($priceRaw) ? (float)$priceRaw : 0.0;
  $image_url = trim((string)($_POST['image_url'] ?? ''));

  if ($name === '' || $price <= 0) {
    $_SESSION['flash'] = "Please provide valid product name and price.";
    header("Location: admin.php#add");
    exit;
  }

  $image_path = '';

  // (1) Upload file
  if (isset($_FILES['image_file']) && $_FILES['image_file']['error'] === UPLOAD_ERR_OK) {
    $uploadDir = "uploads/";
    if (!is_dir($uploadDir)) mkdir($uploadDir, 0755, true);

    $allowedExt = ['jpg','jpeg','png','gif','webp'];
    $ext = strtolower(pathinfo($_FILES['image_file']['name'], PATHINFO_EXTENSION));
    $ext = preg_replace('/[^a-z0-9]/', '', $ext);

    if (!in_array($ext, $allowedExt, true)) {
      $_SESSION['flash'] = "Only JPG, JPEG, PNG, GIF, WEBP images are allowed.";
      header("Location: admin.php#add");
      exit;
    }

    $fileName = time() . "_" . bin2hex(random_bytes(6)) . "." . $ext;
    $targetFile = $uploadDir . $fileName;

    if (!move_uploaded_file($_FILES['image_file']['tmp_name'], $targetFile)) {
      $_SESSION['flash'] = "Image upload failed.";
      header("Location: admin.php#add");
      exit;
    }
    $image_path = $targetFile;
  }
  // (2) URL
  elseif ($image_url !== '') {
    if (!preg_match('~^https?://~i', $image_url)) {
      $_SESSION['flash'] = "Image URL must start with http:// or https://";
      header("Location: admin.php#add");
      exit;
    }
    $image_path = $image_url;
  }
  // (3) keep current when editing
  else {
    if ($id !== '') $image_path = (string)($_POST['current_image'] ?? '');
    if ($image_path === '') {
      $_SESSION['flash'] = "Please provide an image file or URL.";
      header("Location: admin.php#add");
      exit;
    }
  }

  if ($id !== '') {
    $pid = (int)$id;
    $stmt = $con->prepare("UPDATE products SET name=?, price=?, image=? WHERE id=?");
    $stmt->bind_param("sdsi", $name, $price, $image_path, $pid);
    $stmt->execute();
    $stmt->close();
    $_SESSION['flash'] = "Product updated successfully.";
  } else {
    $stmt = $con->prepare("INSERT INTO products (name, price, image) VALUES (?, ?, ?)");
    $stmt->bind_param("sds", $name, $price, $image_path);
    $stmt->execute();
    $stmt->close();
    $_SESSION['flash'] = "Product added successfully.";
  }

  header("Location: admin.php#products");
  exit;
}

/* ----- 5.4 UPDATE ITEM STATUS (POST + CSRF) ----- */
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['update_item_status'])) {
  $token = (string)($_POST['csrf_token'] ?? '');
  if (!csrf_ok($token, $csrf)) {
    $_SESSION['flash'] = "Invalid request (CSRF).";
    header("Location: admin.php#customerOrders");
    exit;
  }

  if (!$hasItemStatus) {
    $_SESSION['flash'] = "Status feature not available (order_items.status column missing).";
    header("Location: admin.php#customerOrders");
    exit;
  }

  $itemId = (int)($_POST['item_id'] ?? 0);
  $newStatus = strtoupper(trim((string)($_POST['status'] ?? '')));

  if ($itemId <= 0 || !in_array($newStatus, $allowedStatuses, true)) {
    $_SESSION['flash'] = "Invalid item/status.";
    header("Location: admin.php#customerOrders");
    exit;
  }

  $stmt = $con->prepare("UPDATE order_items SET status = ? WHERE id = ?");
  $stmt->bind_param("si", $newStatus, $itemId);
  $stmt->execute();
  $stmt->close();

  $_SESSION['flash'] = "Item status updated.";
  header("Location: admin.php#customerOrders");
  exit;
}

/* ----- 5.5 DELETE ORDERED ITEM (POST + CSRF) only if PENDING when status exists ----- */
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['admin_delete_item'])) {
  $token = (string)($_POST['csrf_token'] ?? '');
  if (!csrf_ok($token, $csrf)) {
    $_SESSION['flash'] = "Invalid request (CSRF).";
    header("Location: admin.php#customerOrders");
    exit;
  }

  $itemId = (int)($_POST['item_id'] ?? 0);
  if ($itemId <= 0) {
    $_SESSION['flash'] = "Invalid item selected.";
    header("Location: admin.php#customerOrders");
    exit;
  }

  // If status exists, enforce pending-only delete
  $orderId = 0;
  $itemStatus = 'PENDING';

  if ($hasItemStatus) {
    $stmtChk = $con->prepare("SELECT order_id, status FROM order_items WHERE id=? LIMIT 1");
    $stmtChk->bind_param("i", $itemId);
    $stmtChk->execute();
    $chk = $stmtChk->get_result()->fetch_assoc();
    $stmtChk->close();

    if (!$chk) {
      $_SESSION['flash'] = "Item not found.";
      header("Location: admin.php#customerOrders");
      exit;
    }

    $orderId = (int)$chk['order_id'];
    $itemStatus = strtoupper(trim((string)$chk['status']));
    if ($itemStatus !== 'PENDING') {
      $_SESSION['flash'] = "Delete allowed only for PENDING items.";
      header("Location: admin.php#customerOrders");
      exit;
    }
  } else {
    // No status column: still need order_id
    $stmtChk = $con->prepare("SELECT order_id FROM order_items WHERE id=? LIMIT 1");
    $stmtChk->bind_param("i", $itemId);
    $stmtChk->execute();
    $chk = $stmtChk->get_result()->fetch_assoc();
    $stmtChk->close();

    if (!$chk) {
      $_SESSION['flash'] = "Item not found.";
      header("Location: admin.php#customerOrders");
      exit;
    }
    $orderId = (int)$chk['order_id'];
  }

  $con->begin_transaction();
  try {
    $stmtDel = $con->prepare("DELETE FROM order_items WHERE id=?");
    $stmtDel->bind_param("i", $itemId);
    $stmtDel->execute();
    if ($stmtDel->affected_rows < 1) throw new Exception("Not deleted");
    $stmtDel->close();

    $stmtSum = $con->prepare("SELECT COALESCE(SUM(line_total),0) AS total FROM order_items WHERE order_id=?");
    $stmtSum->bind_param("i", $orderId);
    $stmtSum->execute();
    $sum = $stmtSum->get_result()->fetch_assoc();
    $stmtSum->close();

    $newTotal = (float)($sum['total'] ?? 0);

    if ($newTotal <= 0) {
      $stmtDelOrder = $con->prepare("DELETE FROM orders WHERE id=?");
      $stmtDelOrder->bind_param("i", $orderId);
      $stmtDelOrder->execute();
      $stmtDelOrder->close();
    } else {
      $stmtUpd = $con->prepare("UPDATE orders SET total_amount=? WHERE id=?");
      $stmtUpd->bind_param("di", $newTotal, $orderId);
      $stmtUpd->execute();
      $stmtUpd->close();
    }

    $con->commit();
    $_SESSION['flash'] = "Item deleted successfully.";
  } catch (Throwable $e) {
    $con->rollback();
    $_SESSION['flash'] = "Could not delete item. Try again.";
  }

  header("Location: admin.php#customerOrders");
  exit;
}

/* =============================================================================
   6) FETCH DATA
============================================================================= */
$products = $con->query("SELECT * FROM products ORDER BY id DESC");

/* =========================
   Pagination
========================= */
$perPage = 12;
$page = max(1, (int)($_GET['page'] ?? 1));
$offset = ($page - 1) * $perPage;

$totalRows = 0;
$countQ = $con->query("SELECT COUNT(*) AS c FROM order_items");
if ($countQ) {
  $tmp = $countQ->fetch_assoc();
  $totalRows = (int)($tmp['c'] ?? 0);
}

$totalPages = max(1, (int)ceil($totalRows / $perPage));
if ($page > $totalPages) {
  $page = $totalPages;
  $offset = ($page - 1) * $perPage;
}

/* orders (item-wise) */
$statusSelect = $hasItemStatus ? "oi.status AS item_status" : "'PENDING' AS item_status";
$joinProducts = $hasProductId
  ? "LEFT JOIN products p ON p.id = oi.product_id"
  : "LEFT JOIN products p ON p.name = oi.product_name";

$sql = "
  SELECT
    o.id AS order_id,
    o.full_name,
    COALESCE(o.email,'') AS email,
    o.phone,
    o.address,
    o.payment_method,
    COALESCE(o.notes,'') AS notes,
    o.created_at,

    oi.id AS item_id,
    oi.product_name,
    oi.unit_price,
    oi.quantity,
    oi.line_total,
    $statusSelect,
    p.image AS product_image
  FROM orders o
  INNER JOIN order_items oi ON oi.order_id = o.id
  $joinProducts
  ORDER BY o.id DESC, oi.id ASC
";

$orderRows = [];
$sqlPaged = $sql . " LIMIT ? OFFSET ?";
$stmt = $con->prepare($sqlPaged);
$stmt->bind_param("ii", $perPage, $offset);
$stmt->execute();
$res = $stmt->get_result();
while ($r = $res->fetch_assoc()) $orderRows[] = $r;
$stmt->close();

/* edit form helpers */
$curImg = (string)($edit_product['image'] ?? '');
$isUrl = (bool)preg_match('~^https?://~i', $curImg);
?>
<!DOCTYPE html>
<html lang="en">
<head>
<!-- Favicon -->
<link rel="icon" href="rimpoche_logo.png" type="image/png">
<link rel="apple-touch-icon" href="rimpoche_logo.png">
<link rel="manifest" href="site.webmanifest">
<meta name="theme-color" content="#0f172a">

<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>Admin Dashboard - Handicraft Store</title>

<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800;900&display=swap" rel="stylesheet">
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css"/>

<style>
:root{
  --bg:#f6f8fc;
  --card:#ffffff;
  --text:#0f172a;
  --muted:#64748b;
  --border:rgba(15,23,42,.10);
  --shadow:0 10px 30px rgba(2,6,23,.08);
  --primary:#2563eb;
  --primary2:#1d4ed8;
  --radius:16px;
}
*{box-sizing:border-box}
html,body{height:100%}
body{
  margin:0;
  font-family:Inter,system-ui,-apple-system,Segoe UI,Roboto,Arial,sans-serif;
  color:var(--text);
  background:
    radial-gradient(1200px 600px at 10% 0%, rgba(37,99,235,.10), transparent 60%),
    radial-gradient(900px 500px at 85% 0%, rgba(245,158,11,.10), transparent 55%),
    var(--bg);
}
a{color:inherit;text-decoration:none}
.no-scroll{overflow:hidden}

.sidebar{
  width:288px;
  position:fixed; inset:0 auto 0 0;
  height:100vh;
  background:linear-gradient(180deg,#0b1220,#0f172a);
  color:#e5e7eb;
  border-right:1px solid rgba(148,163,184,.12);
  padding:18px;
  display:flex;
  flex-direction:column;
  gap:16px;
  z-index:50;
}
.brand{
  display:flex;align-items:center;gap:12px;
  padding:12px;border-radius:var(--radius);
  background:rgba(148,163,184,.08);
  border:1px solid rgba(148,163,184,.12);
}
.brand .logo{
  width:44px;height:44px;border-radius:14px;
  display:grid;place-items:center;
  background:rgba(37,99,235,.18);color:#bfdbfe;
}
.brand .title{font-weight:950;letter-spacing:.2px}
.brand .sub{font-size:12px;color:rgba(226,232,240,.75);font-weight:800;margin-top:2px}
.nav{display:flex;flex-direction:column;gap:8px}
.nav a{
  display:flex;align-items:center;gap:12px;
  padding:12px;border-radius:14px;
  font-weight:900;color:rgba(226,232,240,.92);
  border:1px solid transparent;
  transition:transform .12s ease,background .12s ease,border-color .12s ease;
}
.nav a i{width:18px;text-align:center;opacity:.95}
.nav a:hover{background:rgba(148,163,184,.10);border-color:rgba(148,163,184,.12);transform:translateY(-1px)}
.nav a.active{background:rgba(37,99,235,.18);border-color:rgba(37,99,235,.35);color:#eff6ff}
.nav a.danger{color:rgba(254,226,226,.95)}
.nav a.danger:hover{background:rgba(239,68,68,.14);border-color:rgba(239,68,68,.25)}
.sidebarFooter{margin-top:auto}

.overlay{
  display:none;position:fixed;inset:0;
  background:rgba(2,6,23,.55);
  z-index:40;
  opacity:0;pointer-events:none;
  transition:opacity .15s ease;
}
.overlay.show{opacity:1;pointer-events:auto}

.main{margin-left:288px;padding:22px}
.mainInner{max-width:1320px;margin:0 auto}

.topbar{
  position:sticky;top:14px;z-index:10;
  display:flex;align-items:center;justify-content:space-between;gap:12px;
  padding:14px 16px;
  background:rgba(255,255,255,.78);
  border:1px solid var(--border);
  border-radius:var(--radius);
  box-shadow:0 12px 28px rgba(2,6,23,.06);
  backdrop-filter:blur(10px);
}
.topbarLeft{display:flex;align-items:center;gap:12px;min-width:0}
.menuToggle{
  display:none;
  border:1px solid var(--border);
  background:var(--card);
  border-radius:14px;
  width:44px;height:44px;
  place-items:center;
  cursor:pointer;font-weight:950;
}
.topbar h1{margin:0;font-size:18px;font-weight:950;letter-spacing:.2px;white-space:nowrap}
.crumbs{font-size:12px;font-weight:900;color:var(--muted);margin-top:2px}
.userPill{
  display:flex;align-items:center;gap:10px;
  padding:10px 12px;border-radius:999px;
  background:var(--card);border:1px solid var(--border);
  font-weight:950;white-space:nowrap;
}
.userPill i{color:var(--muted)}

.flash{
  margin-top:14px;
  background:rgba(34,197,94,.10);
  border:1px solid rgba(34,197,94,.25);
  color:#166534;
  padding:12px 14px;border-radius:var(--radius);
  font-weight:950;display:flex;gap:10px;align-items:flex-start;
  box-shadow:0 8px 22px rgba(2,6,23,.06);
}

section{margin-top:18px;margin-bottom:26px}
.sectionTitle{display:flex;align-items:flex-end;justify-content:space-between;gap:12px;margin:18px 0 12px}
.sectionTitle h2{margin:0;font-size:16px;font-weight:980;letter-spacing:.2px}
.sectionHint{font-size:12px;color:var(--muted);font-weight:900}
.card{background:var(--card);border:1px solid var(--border);border-radius:var(--radius);box-shadow:var(--shadow)}
.cardPad{padding:16px}

.statsGrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:16px;margin:20px 0}
.statCard{
  background:var(--card);
  border:1px solid var(--border);
  border-radius:18px;
  padding:16px;
  display:flex;align-items:center;gap:14px;
  box-shadow:var(--shadow);
}
.statIcon{width:52px;height:52px;border-radius:16px;display:grid;place-items:center;font-size:20px}
.statIcon.blue{background:#dbeafe;color:#1d4ed8}
.statIcon.orange{background:#fef3c7;color:#92400e}
.statIcon.green{background:#dcfce7;color:#166534}
.statLabel{font-size:12px;font-weight:900;color:var(--muted)}
.statValue{font-size:22px;font-weight:980}

.toolbar{
  display:flex;gap:12px;flex-wrap:wrap;align-items:center;justify-content:space-between;
  padding:14px;border-bottom:1px solid var(--border);
  background:rgba(2,6,23,.02);
}
.search{
  display:flex;align-items:center;gap:10px;
  padding:10px 12px;border-radius:999px;
  border:1px solid var(--border);
  background:var(--card);
  min-width:min(640px,100%);
}
.search i{color:var(--muted)}
.search input{
  border:none;outline:none;width:100%;
  font:inherit;font-weight:800;background:transparent;color:var(--text);
}
select.filter{border-radius:999px;padding:10px 12px;font-weight:900;border:1px solid var(--border);background:var(--card)}

.tableWrap{padding:14px;overflow:auto}
.table{
  width:100%;
  border-collapse:separate;border-spacing:0;
  border:1px solid var(--border);
  border-radius:var(--radius);
  overflow:hidden;background:var(--card);
}
.table thead th{
  position:sticky;top:0;z-index:2;
  text-align:left;
  font-size:12px;text-transform:uppercase;letter-spacing:.35px;
  color:#475569;
  background:#f8fafc;
  padding:12px;border-bottom:1px solid var(--border);
  white-space:nowrap;
}
.table tbody td{
  padding:12px;border-bottom:1px solid rgba(15,23,42,.06);
  font-size:13px;vertical-align:top;
}
.table tbody tr:nth-child(even){background:rgba(2,6,23,.015)}
.table tbody tr:hover{background:rgba(37,99,235,.045)}
.table tbody tr:last-child td{border-bottom:none}

.money{font-weight:980;color:#92400e;white-space:nowrap}
.muted{color:var(--muted);font-weight:900}

.smallForm{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.smallSelect{padding:10px;border-radius:14px;border:1px solid var(--border);font-weight:950;background:var(--card)}
.smallBtn{
  padding:10px 12px;border-radius:14px;
  border:1px solid rgba(37,99,235,.35);
  background:rgba(37,99,235,.10);
  color:var(--primary2);
  font-weight:980;cursor:pointer;
}
.smallBtn:hover{transform:translateY(-1px);box-shadow:0 10px 18px rgba(2,6,23,.08)}

.pill{
  display:inline-flex;align-items:center;gap:8px;
  font-weight:980;font-size:12px;
  padding:8px 10px;border-radius:999px;
  border:1px solid rgba(15,23,42,.10);
  background:var(--card);white-space:nowrap;
}
.pill.pending{border-color:rgba(245,158,11,.35);background:rgba(245,158,11,.12);color:#92400e}
.pill.processing{border-color:rgba(37,99,235,.35);background:rgba(37,99,235,.12);color:#1d4ed8}
.pill.shipped{border-color:rgba(168,85,247,.35);background:rgba(168,85,247,.12);color:#6d28d9}
.pill.delivered,.pill.paid{border-color:rgba(34,197,94,.35);background:rgba(34,197,94,.12);color:#166534}
.pill.cancelled{border-color:rgba(239,68,68,.35);background:rgba(239,68,68,.12);color:#991b1b}
.pill.unknown{border-color:rgba(100,116,139,.30);background:rgba(100,116,139,.10);color:#334155}

/* Payment pills */
.pill.cod{border-color:rgba(100,116,139,.30);background:rgba(100,116,139,.10);color:#334155}
.pill.esewa{border-color:rgba(34,197,94,.35);background:rgba(34,197,94,.10);color:#166534}
.pill.bank{border-color:rgba(59,130,246,.35);background:rgba(59,130,246,.10);color:#1d4ed8}
.pill.card{border-color:rgba(245,158,11,.35);background:rgba(245,158,11,.10);color:#92400e}

.thumb{width:54px;height:54px;border-radius:14px;object-fit:cover;border:1px solid var(--border);background:var(--card)}

.btn{
  display:inline-flex;align-items:center;justify-content:center;gap:10px;
  padding:11px 14px;border-radius:14px;
  border:1px solid transparent;
  font-weight:950;font-size:13px;cursor:pointer;
  transition:transform .12s ease,box-shadow .12s ease,background .12s ease,border-color .12s ease;
  user-select:none;white-space:nowrap;
}
.btn:hover{transform:translateY(-1px);box-shadow:0 10px 18px rgba(2,6,23,.08)}
.btnSoft{background:rgba(37,99,235,.10);border-color:rgba(37,99,235,.25);color:var(--primary2)}
.btnPrimary{background:var(--primary);border-color:rgba(37,99,235,.55);color:#fff}
.btnDanger{background:rgba(239,68,68,.10);border-color:rgba(239,68,68,.25);color:#b91c1c}

.formGrid{display:grid;grid-template-columns:1fr 220px;gap:12px}
.formGrid2{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.formRow{margin-bottom:12px}
label{display:block;font-size:12px;font-weight:950;color:var(--muted);margin-bottom:6px}
input[type="text"],input[type="number"],input[type="file"]{
  width:100%;padding:12px;border-radius:14px;border:1px solid var(--border);
  background:var(--card);font:inherit;font-weight:800;
}
input[type="file"]{padding:10px}

.products{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:16px}
.product-card{
  background:var(--card);border:1px solid var(--border);border-radius:var(--radius);
  box-shadow:var(--shadow);overflow:hidden;display:flex;flex-direction:column;
}
.product-media{height:180px;display:flex;align-items:center;justify-content:center;padding:12px;border-bottom:1px solid rgba(15,23,42,.06)}
.product-media img{width:100%;height:100%;object-fit:contain}
.product-body{padding:14px;display:flex;flex-direction:column;gap:10px}
.product-title{font-weight:980;margin:0;font-size:15px}
.product-price{font-weight:980;color:#92400e}
.product-actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:6px}

.pager{display:flex;gap:8px;justify-content:center;margin:16px 0;flex-wrap:wrap}

@media (max-width:900px){
  .menuToggle{display:grid}
  .main{margin-left:0;padding:14px}
  .sidebar{transform:translateX(-105%);transition:transform .18s ease}
  .sidebar.open{transform:translateX(0)}
  .overlay{display:block}
  .formGrid{grid-template-columns:1fr}
  .formGrid2{grid-template-columns:1fr}
}
</style>
</head>

<body>

<aside class="sidebar" id="sidebar">
  <div class="brand">
    <div class="logo"><i class="fa-solid fa-hand-holding-heart"></i></div>
    <div>
      <div class="title">Handicraft Store</div>
      <div class="sub">Admin Dashboard</div>
    </div>
  </div>

  <nav class="nav" id="sideNav">
    <a href="#customerOrders" class="active"><i class="fa-solid fa-receipt"></i><span>Customer Orders</span></a>
    <a href="#add"><i class="fa-solid fa-plus"></i><span><?= $edit_product ? 'Edit Product' : 'Add Product' ?></span></a>
    <a href="#products"><i class="fa-solid fa-box"></i><span>Products</span></a>
  </nav>

  <div class="sidebarFooter nav">
    <a class="danger" href="logout.php"><i class="fa-solid fa-right-from-bracket"></i><span>Logout</span></a>
  </div>
</aside>

<div class="overlay" id="overlay" aria-hidden="true"></div>

<div class="main">
  <div class="mainInner">

    <header class="topbar">
      <div class="topbarLeft">
        <button class="menuToggle" id="menuToggle" type="button" aria-label="Open menu">
          <i class="fa-solid fa-bars"></i>
        </button>
        <div style="min-width:0;">
          <h1>Admin Dashboard</h1>
          <div class="crumbs">Manage orders & products</div>
        </div>
      </div>

      <div class="topbarRight">
        <div class="userPill"><i class="fa-solid fa-user"></i> Admin</div>
      </div>
    </header>

    <?php if ($flash !== ''): ?>
      <div class="flash" id="flashMsg"><i class="fa-solid fa-circle-check"></i> <?= e($flash) ?></div>
    <?php endif; ?>

    <!-- STATS -->
    <section>
      <div class="statsGrid">
        <div class="statCard">
          <div class="statIcon blue"><i class="fa-solid fa-receipt"></i></div>
          <div>
            <div class="statLabel">Total Ordered Items</div>
            <div class="statValue"><?= (int)$stats['items'] ?></div>
          </div>
        </div>

        <div class="statCard">
          <div class="statIcon orange"><i class="fa-solid fa-hourglass-half"></i></div>
          <div>
            <div class="statLabel">Pending Items</div>
            <div class="statValue"><?= (int)$stats['pending'] ?></div>
          </div>
        </div>

        <div class="statCard">
          <div class="statIcon green"><i class="fa-solid fa-wallet"></i></div>
          <div>
            <div class="statLabel">Total Revenue</div>
            <div class="statValue">Rs. <?= number_format((float)$stats['revenue'],0) ?></div>
          </div>
        </div>
      </div>
    </section>

    <!-- CUSTOMER ORDERS -->
    <section id="customerOrders">
      <div class="sectionTitle">
        <h2>All Customer Ordered Products</h2>
        <div class="sectionHint">
          Search + filter works on current page •
          <a class="btn btnSoft" href="?export=orders"><i class="fa-solid fa-file-csv"></i> Export CSV</a>
        </div>
      </div>

      <div class="card">
        <div class="toolbar">
          <div class="search">
            <i class="fa-solid fa-magnifying-glass"></i>
            <input id="searchBox" type="text" placeholder="Search customer, email, phone, address, product, status, payment, ref..." autocomplete="off">
          </div>

          <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:center;">
            <select id="statusFilter" class="filter" <?= $hasItemStatus ? '' : 'disabled' ?>>
              <option value="">All statuses</option>
              <?php foreach ($allowedStatuses as $st): ?>
                <option value="<?= e($st) ?>"><?= e($st) ?></option>
              <?php endforeach; ?>
            </select>

            <select id="paymentFilter" class="filter">
              <option value="">All payments</option>
              <option value="COD">COD</option>
              <option value="ESEWA">ESEWA</option>
              <option value="BANK">BANK</option>
              <option value="CARD">CARD</option>
            </select>
          </div>
        </div>

        <div class="tableWrap">
          <table class="table">
            <thead>
              <tr>
                <th style="width:60px;">S.N.</th>
                <th style="width:86px;">Image</th>
                <th>Product</th>
                <th style="width:90px;">Qty</th>
                <th style="width:120px;">Unit</th>
                <th style="width:130px;">Line Total</th>
                <th style="width:290px;">Customer</th>
                <th style="width:160px;">Item Status</th>
                <th style="width:190px;">Placed</th>
                <th style="width:160px;">Payment</th>
                <th style="width:260px;">Update</th>
                <th style="width:140px;">Delete</th>
              </tr>
            </thead>

            <tbody>
            <?php if (empty($orderRows)): ?>
              <tr><td colspan="12" class="muted">No ordered products found.</td></tr>
            <?php else: ?>
              <?php $sn = $offset + 1; foreach($orderRows as $r):
                $statusUpper = strtoupper((string)($r['item_status'] ?? 'PENDING'));
                if (!$hasItemStatus) $statusUpper = 'PENDING';

                $meta = status_meta($statusUpper);

                $paymentUpper = normalize_payment((string)($r['payment_method'] ?? ''));
                $payMeta = payment_meta($paymentUpper);

                $payRef = extract_payment_ref((string)($r['notes'] ?? ''));

                $searchBlob = strtoupper(
                  (string)$r['full_name'].' '.
                  (string)$r['email'].' '.
                  (string)$r['phone'].' '.
                  (string)$r['address'].' '.
                  (string)$r['product_name'].' '.
                  $paymentUpper.' '.
                  $payRef.' '.
                  $statusUpper
                );

                $img = (string)($r['product_image'] ?? '');
                $canDelete = (!$hasItemStatus) ? true : ($statusUpper === 'PENDING');
              ?>
                <tr class="itemRow"
                    data-search="<?= e($searchBlob) ?>"
                    data-status="<?= e($statusUpper) ?>"
                    data-payment="<?= e($paymentUpper) ?>">
                  <td class="muted"><?= $sn ?></td>

                  <td>
                    <img class="thumb"
                         src="<?= e($img !== '' ? $img : $NO_IMAGE) ?>"
                         alt="<?= e($r['product_name']) ?>"
                         onerror="this.onerror=null;this.src='<?= e($NO_IMAGE) ?>';">
                  </td>

                  <td>
                    <div style="font-weight:980;"><?= e($r['product_name']) ?></div>
                    <div class="muted" style="font-size:12px;margin-top:4px;">Order #<?= (int)$r['order_id'] ?></div>
                  </td>

                  <td><?= (int)$r['quantity'] ?></td>
                  <td class="money">Rs. <?= number_format((float)$r['unit_price'],0) ?></td>
                  <td class="money">Rs. <?= number_format((float)$r['line_total'],0) ?></td>

                  <td>
                    <div style="font-weight:980;"><?= e($r['full_name']) ?></div>
                    <?php if (!empty($r['email'])): ?>
                      <div class="muted" style="font-size:12px;margin-top:4px;">✉️ <?= e($r['email']) ?></div>
                    <?php endif; ?>
                    <div class="muted" style="font-size:12px;margin-top:4px;">📞 <?= e($r['phone']) ?></div>
                    <div class="muted" style="font-size:12px;margin-top:2px;">📍 <?= e($r['address']) ?></div>
                  </td>

                  <td>
                    <span class="pill <?= e($meta['cls']) ?>">
                      <i class="fa-solid <?= e($meta['icon']) ?>"></i> <?= e($meta['label']) ?>
                    </span>
                    <?php if (!$hasItemStatus): ?>
                      <div class="muted" style="font-size:12px;margin-top:6px;">(Status column missing)</div>
                    <?php endif; ?>
                  </td>

                  <td class="muted"><?= e(pretty_date($r['created_at'] ?? '')) ?></td>

                  <td>
                    <span class="pill <?= e($payMeta['cls']) ?>">
                      <i class="fa-solid <?= e($payMeta['icon']) ?>"></i> <?= e($payMeta['label']) ?>
                    </span>
                    <?php if ($payRef !== ''): ?>
                      <div class="muted" style="font-size:12px;margin-top:6px;">
                        Ref: <strong><?= e($payRef) ?></strong>
                      </div>
                    <?php endif; ?>
                  </td>

                  <td>
                    <?php if ($hasItemStatus): ?>
                      <form method="POST" class="smallForm">
                        <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>">
                        <input type="hidden" name="item_id" value="<?= (int)$r['item_id'] ?>">
                        <select name="status" class="smallSelect">
                          <?php foreach ($allowedStatuses as $st): ?>
                            <option value="<?= e($st) ?>" <?= ($st === $statusUpper ? 'selected' : '') ?>><?= e($st) ?></option>
                          <?php endforeach; ?>
                        </select>
                        <button class="smallBtn" type="submit" name="update_item_status" value="1">
                          <i class="fa-solid fa-floppy-disk"></i> Save
                        </button>
                      </form>
                    <?php else: ?>
                      <span class="muted">—</span>
                    <?php endif; ?>
                  </td>

                  <td>
                    <?php if ($canDelete): ?>
                      <form method="POST" onsubmit="return confirm('Delete this ordered item?');">
                        <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>">
                        <input type="hidden" name="item_id" value="<?= (int)$r['item_id'] ?>">
                        <button class="btn btnDanger" type="submit" name="admin_delete_item" value="1">
                          <i class="fa-solid fa-trash"></i> Delete
                        </button>
                      </form>
                    <?php else: ?>
                      <span class="muted">—</span>
                    <?php endif; ?>
                  </td>
                </tr>
              <?php $sn++; endforeach; ?>
            <?php endif; ?>
            </tbody>
          </table>

          <?php if ($totalPages > 1): ?>
            <div class="pager">
              <?php $prev = max(1, $page - 1); $next = min($totalPages, $page + 1); ?>
              <a class="btn btnSoft" href="?page=<?= $prev ?>#customerOrders"><i class="fa-solid fa-chevron-left"></i> Prev</a>
              <?php
                $start = max(1, $page - 3);
                $end   = min($totalPages, $page + 3);
                if ($start > 1) {
                  echo '<a class="btn btnSoft" href="?page=1#customerOrders">1</a>';
                  if ($start > 2) echo '<span class="muted" style="padding:10px 6px;">…</span>';
                }
                for ($i=$start; $i<=$end; $i++){
                  $cls = ($i===$page) ? 'btnPrimary' : 'btnSoft';
                  echo '<a class="btn '.$cls.'" href="?page='.$i.'#customerOrders">'.$i.'</a>';
                }
                if ($end < $totalPages) {
                  if ($end < $totalPages - 1) echo '<span class="muted" style="padding:10px 6px;">…</span>';
                  echo '<a class="btn btnSoft" href="?page='.$totalPages.'#customerOrders">'.$totalPages.'</a>';
                }
              ?>
              <a class="btn btnSoft" href="?page=<?= $next ?>#customerOrders">Next <i class="fa-solid fa-chevron-right"></i></a>
            </div>
          <?php endif; ?>

          <div class="muted" style="text-align:center;font-size:12px;margin:10px 0 14px;">
            Showing <?= ($totalRows ? ($offset+1) : 0) ?>–<?= min($totalRows, $offset + count($orderRows)) ?> of <?= $totalRows ?> ordered items
          </div>

        </div>
      </div>
    </section>

    <!-- ADD / EDIT PRODUCT -->
    <section id="add">
      <div class="sectionTitle">
        <h2><?= $edit_product ? "Edit Product" : "Add New Product" ?></h2>
        <div class="sectionHint">Upload an image or paste a URL</div>
      </div>

      <form class="card cardPad" action="admin.php" method="POST" enctype="multipart/form-data">
        <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>">
        <input type="hidden" name="id" value="<?= e($edit_product['id'] ?? '') ?>">
        <input type="hidden" name="current_image" value="<?= e($edit_product['image'] ?? '') ?>">

        <div class="formGrid formRow">
          <div>
            <label>Product Name</label>
            <input type="text" name="name" required value="<?= e($edit_product['name'] ?? '') ?>" placeholder="e.g. Handmade Basket">
          </div>
          <div>
            <label>Price (Rs.)</label>
            <input type="number" step="0.01" name="price" required value="<?= e($edit_product['price'] ?? '') ?>" placeholder="e.g. 1200">
          </div>
        </div>

        <div class="formGrid2 formRow">
          <div>
            <label>Image URL (optional)</label>
            <input type="text" name="image_url" value="<?= e($isUrl ? $curImg : '') ?>" placeholder="https://example.com/image.jpg">
            <?php if ($edit_product && $curImg !== ''): ?>
              <div class="muted" style="font-size:12px;margin-top:8px;">Current image preview:</div>
              <img src="<?= e($curImg) ?>" alt="Current image"
                   style="max-width:160px;max-height:110px;border-radius:12px;border:1px solid rgba(15,23,42,.12);margin-top:8px;object-fit:cover;background:#fff"
                   onerror="this.onerror=null;this.src='<?= e($NO_IMAGE) ?>';">
            <?php endif; ?>
          </div>
          <div>
            <label>Upload Image</label>
            <input type="file" name="image_file" accept="image/*">
            <div class="muted" style="font-size:12px;margin-top:8px;">(Uploading replaces current image)</div>
          </div>
        </div>

        <button type="submit" class="btn btnPrimary" name="save_product" value="1">
          <i class="fa-solid fa-floppy-disk"></i> <?= $edit_product ? "Update Product" : "Add Product" ?>
        </button>

        <?php if ($edit_product): ?>
          <a class="btn btnSoft" href="admin.php#products" style="margin-left:10px;">
            <i class="fa-solid fa-xmark"></i> Cancel Edit
          </a>
        <?php endif; ?>
      </form>
    </section>

    <!-- PRODUCTS -->
    <section id="products">
      <div class="sectionTitle">
        <h2>Existing Products</h2>
        <div class="sectionHint">Edit or delete products from the catalog</div>
      </div>

      <div class="products">
        <?php if ($products): ?>
          <?php while($row = $products->fetch_assoc()): ?>
            <div class="product-card">
              <div class="product-media">
                <img src="<?= e((string)$row['image']) ?>" alt="<?= e((string)$row['name']) ?>"
                     onerror="this.onerror=null;this.src='<?= e($NO_IMAGE) ?>';">
              </div>

              <div class="product-body">
                <div>
                  <p class="product-title"><?= e((string)$row['name']) ?></p>
                  <div class="product-price">Rs. <?= number_format((float)$row['price'],0) ?></div>
                </div>

                <div class="product-actions">
                  <a href="admin.php?edit_id=<?= (int)$row['id'] ?>#add" class="btn btnSoft">
                    <i class="fa-solid fa-pen"></i> Edit
                  </a>

                  <form method="POST" onsubmit="return confirm('Are you sure you want to delete this product?');">
                    <input type="hidden" name="csrf_token" value="<?= e($csrf) ?>">
                    <input type="hidden" name="delete_id" value="<?= (int)$row['id'] ?>">
                    <button class="btn btnDanger" type="submit" name="delete_product" value="1">
                      <i class="fa-solid fa-trash"></i> Delete
                    </button>
                  </form>
                </div>
              </div>
            </div>
          <?php endwhile; ?>
        <?php endif; ?>
      </div>
    </section>

  </div>
</div>

<script>
(() => {
  // Search + Filter (current page)
  const searchBox = document.getElementById('searchBox');
  const statusFilter = document.getElementById('statusFilter');
  const paymentFilter = document.getElementById('paymentFilter');
  const rows = [...document.querySelectorAll('.itemRow')];

  function applyFilters(){
    const q = (searchBox?.value || '').trim().toUpperCase();
    const st = (statusFilter?.value || '').trim().toUpperCase();
    const pm = (paymentFilter?.value || '').trim().toUpperCase();

    rows.forEach(row => {
      const blob = (row.dataset.search || '').toUpperCase();
      const status = (row.dataset.status || '').toUpperCase();
      const pay = (row.dataset.payment || '').toUpperCase();

      const show =
        (!q || blob.includes(q)) &&
        (!st || status === st) &&
        (!pm || pay === pm);

      row.style.display = show ? '' : 'none';
    });
  }

  searchBox?.addEventListener('input', applyFilters);
  statusFilter?.addEventListener('change', applyFilters);
  paymentFilter?.addEventListener('change', applyFilters);
  applyFilters();

  // Flash auto-hide
  const flash = document.getElementById('flashMsg');
  if (flash) setTimeout(() => flash.style.display = 'none', 3200);

  // Mobile sidebar
  const sidebar = document.getElementById('sidebar');
  const overlay = document.getElementById('overlay');
  const toggleMenu = document.getElementById('menuToggle');

  function openMenu(){
    sidebar?.classList.add('open');
    overlay?.classList.add('show');
    document.body.classList.add('no-scroll');
  }
  function closeMenu(){
    sidebar?.classList.remove('open');
    overlay?.classList.remove('show');
    document.body.classList.remove('no-scroll');
  }

  toggleMenu?.addEventListener('click', () => {
    if (!sidebar) return;
    sidebar.classList.contains('open') ? closeMenu() : openMenu();
  });
  overlay?.addEventListener('click', closeMenu);

  // Active nav item updates while scrolling
  const nav = document.getElementById('sideNav');
  const links = [...(nav?.querySelectorAll('a[href^="#"]') || [])];
  const sections = links
    .map(a => document.querySelector(a.getAttribute('href')))
    .filter(Boolean);

  const setActive = (id) => {
    links.forEach(a => a.classList.toggle('active', a.getAttribute('href') === '#' + id));
  };

  const io = new IntersectionObserver((entries) => {
    const visible = entries
      .filter(en => en.isIntersecting)
      .sort((a,b) => b.intersectionRatio - a.intersectionRatio)[0];
    if (visible?.target?.id) setActive(visible.target.id);
  }, { root: null, threshold: [0.2, 0.35, 0.5] });

  sections.forEach(sec => io.observe(sec));
})();
</script>

</body>
</html>

