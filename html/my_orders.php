<?php
declare(strict_types=1);

/* =============================================================================
   SECURITY HEADERS (safe defaults)
============================================================================= */
header('X-Frame-Options: SAMEORIGIN');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: strict-origin-when-cross-origin');
header('Permissions-Policy: geolocation=(), microphone=(), camera=()');

/* =============================================================================
   SESSION (safer cookie params) - must be before session_start()
============================================================================= */
$secure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');
if (PHP_VERSION_ID >= 70300) {
  session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'secure' => $secure,
    'httponly' => true,
    'samesite' => 'Lax',
  ]);
}
ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');

session_start();
require_once __DIR__ . "/connection.php";

mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

if (!isset($con) || !($con instanceof mysqli)) {
  http_response_code(500);
  die("Database connection not available. Make sure connection.php defines \$con as mysqli.");
}
$con->set_charset('utf8mb4');

/* =============================================================================
   1) AUTH GUARD (DO NOT CHANGE REDIRECTION)
============================================================================= */
if (!isset($_SESSION['user_id'])) {
  $_SESSION['redirect_after_login'] = 'my_orders.php';
  header("Location: Userlogin.php?mode=login&redirect=my_orders.php");
  exit;
}
$userId = (int)$_SESSION['user_id'];

/* =============================================================================
   2) HELPERS + CSRF
============================================================================= */
function h($v): string { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }

function column_exists(mysqli $con, string $table, string $column): bool {
  $table  = $con->real_escape_string($table);
  $column = $con->real_escape_string($column);
  $res = $con->query("SHOW COLUMNS FROM `$table` LIKE '$column'");
  return $res && $res->num_rows > 0;
}

function csrf_token(): string {
  if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
  }
  return (string)$_SESSION['csrf_token'];
}
function csrf_validate(string $token): bool {
  $sess = (string)($_SESSION['csrf_token'] ?? '');
  return $sess !== '' && hash_equals($sess, $token);
}
$csrf = csrf_token();

function pretty_date($dt): string {
  if (!$dt) return '-';
  try {
    $d = new DateTime((string)$dt);
    // output safe HTML parts (date + small time)
    return h($d->format('M j, Y')) . ' <span class="time">' . h($d->format('g:i A')) . '</span>';
  } catch (Throwable $e) {
    return h((string)$dt);
  }
}

function safe_image_src(?string $src): string {
  $src = trim((string)$src);
  if ($src === '' || preg_match('~^\s*(javascript:|data:)~i', $src)) return 'assets/no-image.png';
  if (strpos($src, '..') !== false) return 'assets/no-image.png';
  $isHttp = (bool)preg_match('~^https?://~i', $src);
  $isRelative = (bool)preg_match('~^[a-zA-Z0-9_\-./]+$~', $src);
  return ($isHttp || $isRelative) ? $src : 'assets/no-image.png';
}

/**
 * Status chips:
 * - Your schema: orders.status = PENDING/CONFIRMED/SHIPPED/DELIVERED/CANCELLED
 * - Kept compatibility for PROCESSING/PAID if you later add them.
 */
function status_meta(string $status): array {
  $s = strtoupper(trim($status));
  return match ($s) {
    'PENDING'    => ['label'=>'Pending',    'cls'=>'status-pending', 'icon'=>'fa-hourglass-start'],
    'CONFIRMED'  => ['label'=>'Confirmed',  'cls'=>'status-blue',    'icon'=>'fa-circle-check'],
    'PROCESSING' => ['label'=>'Processing', 'cls'=>'status-blue',    'icon'=>'fa-gears'],
    'PAID'       => ['label'=>'Paid',       'cls'=>'status-blue',    'icon'=>'fa-circle-check'],
    'SHIPPED'    => ['label'=>'Shipped',    'cls'=>'status-purple',  'icon'=>'fa-truck-fast'],
    'DELIVERED'  => ['label'=>'Delivered',  'cls'=>'status-success', 'icon'=>'fa-box-open'],
    'CANCELLED'  => ['label'=>'Cancelled',  'cls'=>'status-danger',  'icon'=>'fa-ban'],
    default      => ['label'=>($status !== '' ? $status : 'Unknown'), 'cls'=>'status-gray', 'icon'=>'fa-circle-question'],
  };
}

/* =============================================================================
   Header cart badge (safe)
============================================================================= */
$cart = $_SESSION['cart'] ?? [];
if (!is_array($cart)) $cart = [];
$cartCount = (int)array_sum(array_map('intval', $cart));

$userName = (string)(
  $_SESSION['user_name']
  ?? $_SESSION['full_name']
  ?? $_SESSION['username']
  ?? $_SESSION['email']
  ?? 'User'
);

/* =============================================================================
   Flash message
============================================================================= */
$flash = (string)($_SESSION['flash'] ?? '');
unset($_SESSION['flash']);

/* =============================================================================
   3) DELETE LOGIC (BUG FIX)
   - Your provided schema does NOT have order_items.status.
   - This code supports BOTH:
       A) If order_items.status exists -> require item_status = PENDING AND order_status = PENDING
       B) Otherwise -> require order_status = PENDING
   - Also uses order_items.product_id join if available.
============================================================================= */
$hasItemStatus = column_exists($con, 'order_items', 'status');
$hasProductId  = column_exists($con, 'order_items', 'product_id');
$hasOrderStatus = column_exists($con, 'orders', 'status'); // should be true in your schema

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['delete_item'])) {
  $token  = (string)($_POST['csrf_token'] ?? '');
  $itemId = (int)($_POST['item_id'] ?? 0);

  if (!csrf_validate($token)) {
    $_SESSION['flash'] = "Security token invalid. Please refresh.";
    header("Location: my_orders.php");
    exit;
  }

  if ($itemId <= 0) {
    $_SESSION['flash'] = "Invalid item.";
    header("Location: my_orders.php");
    exit;
  }

  // Verify ownership and status rules
  $sqlChk = "
    SELECT
      oi.order_id,
      " . ($hasItemStatus ? "oi.status AS item_status," : "NULL AS item_status,") . "
      " . ($hasOrderStatus ? "o.status AS order_status" : "NULL AS order_status") . "
    FROM order_items oi
    JOIN orders o ON o.id = oi.order_id
    WHERE oi.id = ? AND o.user_id = ?
    LIMIT 1
  ";
  $stmtChk = $con->prepare($sqlChk);
  $stmtChk->bind_param("ii", $itemId, $userId);
  $stmtChk->execute();
  $chk = $stmtChk->get_result()->fetch_assoc();
  $stmtChk->close();

  if (!$chk) {
    $_SESSION['flash'] = "Item not found.";
    header("Location: my_orders.php");
    exit;
  }

  $orderStatus = strtoupper((string)($chk['order_status'] ?? ''));
  $itemStatus  = strtoupper((string)($chk['item_status'] ?? ''));

  // only allow delete when order is PENDING
  if ($hasOrderStatus && $orderStatus !== 'PENDING') {
    $_SESSION['flash'] = "Cannot delete items (order already processed).";
    header("Location: my_orders.php");
    exit;
  }
  // if item status exists, also enforce item pending
  if ($hasItemStatus && $itemStatus !== 'PENDING') {
    $_SESSION['flash'] = "Cannot delete item (already processed).";
    header("Location: my_orders.php");
    exit;
  }

  $con->begin_transaction();
  try {
    $orderId = (int)$chk['order_id'];

    // Delete item
    $stmtDel = $con->prepare("DELETE FROM order_items WHERE id=?");
    $stmtDel->bind_param("i", $itemId);
    $stmtDel->execute();
    $stmtDel->close();

    // Recalculate order total
    $stmtSum = $con->prepare("SELECT COALESCE(SUM(line_total), 0) AS total FROM order_items WHERE order_id=?");
    $stmtSum->bind_param("i", $orderId);
    $stmtSum->execute();
    $rowSum = $stmtSum->get_result()->fetch_assoc();
    $stmtSum->close();

    $newTotal = (float)($rowSum['total'] ?? 0);

    if ($newTotal <= 0) {
      // If no items left, delete order
      $stmtKillOrder = $con->prepare("DELETE FROM orders WHERE id=?");
      $stmtKillOrder->bind_param("i", $orderId);
      $stmtKillOrder->execute();
      $stmtKillOrder->close();
    } else {
      $stmtUpd = $con->prepare("UPDATE orders SET total_amount=? WHERE id=?");
      $stmtUpd->bind_param("di", $newTotal, $orderId);
      $stmtUpd->execute();
      $stmtUpd->close();
    }

    $con->commit();
    $_SESSION['flash'] = "Item successfully removed.";
  } catch (Throwable $e) {
    $con->rollback();
    $_SESSION['flash'] = "Error updating order. Please try again.";
  }

  header("Location: my_orders.php");
  exit;
}

/* =============================================================================
   4) FETCH + GROUP ORDERS (professional layout)
   BUG FIXES:
   - Prefer join on order_items.product_id (schema)
   - Fallback join on name if product_id isn't present
   - Use item status only if column exists; otherwise display order status for each item
============================================================================= */
$joinProducts = $hasProductId
  ? "LEFT JOIN products p ON p.id = oi.product_id"
  : "LEFT JOIN products p ON TRIM(LOWER(p.name)) = TRIM(LOWER(oi.product_name))";

$sql = "
  SELECT
    o.id AS order_id,
    o.payment_method,
    o.created_at,
    " . ($hasOrderStatus ? "o.status AS order_status," : "NULL AS order_status,") . "
    o.total_amount,

    oi.id AS item_id,
    " . ($hasProductId ? "oi.product_id," : "NULL AS product_id,") . "
    oi.product_name,
    oi.unit_price,
    oi.quantity,
    oi.line_total,
    " . ($hasItemStatus ? "oi.status AS item_status," : "NULL AS item_status,") . "

    p.image AS product_image
  FROM orders o
  JOIN order_items oi ON oi.order_id = o.id
  $joinProducts
  WHERE o.user_id = ?
  ORDER BY o.created_at DESC, oi.id ASC
";

$stmt = $con->prepare($sql);
$stmt->bind_param("i", $userId);
$stmt->execute();
$rows = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
$stmt->close();

$orders = [];
$totalSpent = 0.0;
$pendingCount = 0;
$orderCount = 0;

foreach ($rows as $r) {
  $oid = (int)$r['order_id'];
  if (!isset($orders[$oid])) {
    $orderCount++;
    $orders[$oid] = [
      'order_id' => $oid,
      'created_at' => (string)($r['created_at'] ?? ''),
      'payment_method' => (string)($r['payment_method'] ?? ''),
      'order_status' => strtoupper((string)($r['order_status'] ?? '')),
      'total_amount' => (float)($r['total_amount'] ?? 0),
      'items' => [],
    ];
    $totalSpent += (float)($r['total_amount'] ?? 0);
  }

  $itemStatus = strtoupper((string)($r['item_status'] ?? ''));
  $effectiveStatus = $hasItemStatus ? $itemStatus : $orders[$oid]['order_status'];

  if ($effectiveStatus === 'PENDING') $pendingCount++;

  $orders[$oid]['items'][] = [
    'item_id' => (int)$r['item_id'],
    'product_id' => (int)($r['product_id'] ?? 0),
    'product_name' => (string)($r['product_name'] ?? ''),
    'unit_price' => (float)($r['unit_price'] ?? 0),
    'quantity' => (int)($r['quantity'] ?? 0),
    'line_total' => (float)($r['line_total'] ?? 0),
    'status' => $effectiveStatus,
    'product_image' => (string)($r['product_image'] ?? ''),
  ];
}

$ordersList = array_values($orders);
?>
<!DOCTYPE html>
<html lang="en">
<head>
<!-- Favicon -->
<link rel="icon" href="rimpoche_logo.png" type="image/png">
<link rel="apple-touch-icon" href="rimpoche_logo.png">
<link rel="manifest" href="site.webmanifest">
<meta name="theme-color" content="#0f172a">

<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>My Orders | Handicraft Store</title>

<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>

<link href="https://fonts.googleapis.com/css2?family=Playfair+Display:wght@600;700;800&family=Inter:wght@300;400;500;600;700;800;900&display=swap" rel="stylesheet">
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">

<style>
:root{
  --bg:#fbfaf7;
  --card:#ffffff;
  --text:#0f172a;
  --muted:#64748b;
  --border:#e7e5e4;

  --brand:#0f172a;
  --gold:#d4af37;
  --gold2:#f0c94a;

  --radius-lg:18px;
  --radius-md:14px;
  --radius-sm:12px;

  --shadow-soft: 0 8px 18px rgba(15,23,42,.05);
  --shadow: 0 18px 50px rgba(15,23,42,.08);

  --topbar-h: 0px;
  --header-h: 0px;
  --app-offset: 0px;

  --trans: 220ms cubic-bezier(.2,.8,.2,1);
}

*{ box-sizing:border-box; }
body{
  margin:0;
  font-family: 'Inter', system-ui, -apple-system, Segoe UI, Arial, sans-serif;
  background:
    radial-gradient(1200px 500px at 20% -10%, rgba(212,175,55,.12), transparent 60%),
    radial-gradient(900px 450px at 90% 0%, rgba(15,23,42,.07), transparent 55%),
    var(--bg);
  color: var(--text);
  line-height:1.55;
  padding-top: var(--app-offset);
  -webkit-font-smoothing: antialiased;
}
a{ text-decoration:none; color:inherit; }
.container{
  max-width: 1200px;
  margin: 0 auto;
  padding: 0 20px;
}

/* Topbar */
.topbar{
  position:fixed;
  top:0; left:0; right:0;
  background: rgba(15,23,42,.92);
  color: rgba(255,255,255,.92);
  border-bottom: 1px solid rgba(255,255,255,.08);
  z-index: 1200;
  backdrop-filter: blur(10px);
}
.topbar-inner{
  display:flex;
  align-items:center;
  justify-content:space-between;
  gap:12px;
  padding: 10px 0;
  flex-wrap: wrap;
  font-size: 12px;
  font-weight: 900;
}
.pill{
  display:inline-flex;
  align-items:center;
  gap:8px;
  padding: 7px 10px;
  border-radius: 999px;
  background: rgba(255,255,255,.06);
  border: 1px solid rgba(255,255,255,.10);
}
.topbar a:hover{ color: var(--gold2); }

/* Header */
.header-main{
  position:fixed;
  top: var(--topbar-h);
  left:0; right:0;
  background: rgba(255,255,255,.82);
  border-bottom: 1px solid rgba(231,229,228,.9);
  z-index: 1100;
  backdrop-filter: blur(12px);
  transition: box-shadow var(--trans);
}
.header-main.scrolled{ box-shadow: var(--shadow-soft); }

.header-inner{
  display:flex;
  align-items:center;
  justify-content:space-between;
  gap: 14px;
  padding: 14px 0;
  flex-wrap: wrap;
}
.brand{
  display:flex;
  align-items:center;
  gap:12px;
}
.logo{
  width:40px; height:40px;
  object-fit:contain;
  border-radius: 12px;
  background:#fff;
  border:1px solid rgba(231,229,228,.95);
  padding:6px;
}
.brand h1{
  font-family: "Playfair Display", serif;
  font-size: 22px;
  letter-spacing:.3px;
  margin: 0;
  line-height: 1.1;
}
.brand small{
  display:block;
  color: var(--muted);
  font-weight: 800;
  font-size: 12px;
  letter-spacing: .08em;
  text-transform: uppercase;
  margin-top: 3px;
}

.nav-links-top{
  display:flex;
  align-items:center;
  gap:10px;
  flex-wrap: wrap;
}
.nav-links-top a{
  font-weight: 900;
  font-size: 13px;
  padding: 9px 12px;
  border-radius: 999px;
  transition: background var(--trans), transform var(--trans);
}
.nav-links-top a:hover{
  background: rgba(212,175,55,.14);
  transform: translateY(-1px);
}

.nav-actions-top{
  display:flex;
  align-items:center;
  gap:10px;
  flex-wrap: wrap;
}
.btn{
  display:inline-flex;
  align-items:center;
  gap:8px;
  padding: 10px 12px;
  border-radius: 999px;
  font-weight: 950;
  font-size: 13px;
  border: 1px solid transparent;
  background: transparent;
  transition: transform var(--trans), background var(--trans), border-color var(--trans);
  user-select: none;
}
.btn:active{ transform: translateY(0); }
.btn-outline{
  background:#fff;
  border-color: var(--border);
  box-shadow: 0 1px 0 rgba(0,0,0,.02);
}
.btn-outline:hover{ transform: translateY(-1px); border-color: #d6d3d1; background: rgba(15,23,42,.02); }

.user-pill{
  display:inline-flex;
  align-items:center;
  gap:8px;
  padding: 10px 12px;
  border-radius: 999px;
  background:#fff;
  border:1px solid var(--border);
  font-weight: 950;
  font-size: 13px;
  max-width: 220px;
  overflow:hidden;
  text-overflow:ellipsis;
  white-space:nowrap;
}

.cart-chip{
  position:relative;
}
.cart-badge{
  position:absolute;
  top:-6px; right:-6px;
  background: var(--gold);
  color:#111;
  font-size:11px;
  font-weight: 950;
  padding: 2px 7px;
  border-radius: 999px;
  border: 2px solid #fff;
}

/* Main */
.main{
  max-width: 1200px;
  margin: 26px auto 0;
  padding: 0 20px 70px;
}

/* Flash */
.flash{
  background: rgba(5,150,105,.10);
  border: 1px solid rgba(5,150,105,.22);
  color:#065f46;
  padding: 12px 14px;
  border-radius: 14px;
  margin: 16px 0 14px;
  display:flex;
  align-items:center;
  gap:10px;
  font-weight: 900;
  font-size: 13px;
}

/* Header row */
.header-row{
  display:flex;
  justify-content:space-between;
  align-items:flex-end;
  gap:16px;
  flex-wrap:wrap;
  margin: 12px 0 14px;
}
.h-title{
  margin:0;
  font-family: "Playfair Display", serif;
  font-size: 34px;
  letter-spacing: .2px;
}
.h-sub{ margin:8px 0 0; color:var(--muted); font-weight:650; font-size: 13px; }

/* Stats */
.stats{
  display:flex;
  gap:12px;
  flex-wrap:wrap;
}
.stat{
  background:#fff;
  border:1px solid var(--border);
  border-radius: 14px;
  padding: 12px 14px;
  box-shadow: var(--shadow-soft);
  min-width: 170px;
}
.stat .k{ color:var(--muted); font-size: 11px; font-weight: 950; text-transform:uppercase; letter-spacing:.75px; }
.stat .v{ font-weight: 950; font-size: 20px; margin-top: 4px; }

/* Toolbar */
.toolbar{
  background:#fff;
  border:1px solid var(--border);
  border-radius: 16px;
  padding: 14px;
  display:flex;
  gap:12px;
  flex-wrap:wrap;
  align-items:center;
  box-shadow: var(--shadow-soft);
  margin-bottom: 14px;
}
.search{
  flex:1;
  min-width: 260px;
  position: relative;
}
.search i{
  position:absolute;
  left:14px;
  top:50%;
  transform: translateY(-50%);
  color: var(--muted);
  font-size: 14px;
}
.input, .select{
  width:100%;
  padding: 11px 14px 11px 40px;
  border: 1.6px solid var(--border);
  border-radius: 12px;
  font-size: 14px;
  font-family: inherit;
  font-weight: 650;
  background:#fff;
}
.select{
  padding-left: 14px;
}
.input:focus, .select:focus{
  outline:none;
  border-color: rgba(212,175,55,.95);
  box-shadow: 0 0 0 4px rgba(212,175,55,.14);
}
.toolbar-right{
  margin-left:auto;
  display:flex;
  gap:10px;
  flex-wrap:wrap;
  align-items:center;
}
.mini{
  font-size: 12px;
  font-weight: 900;
  color: var(--muted);
}
.btn-small{
  padding: 10px 12px;
  border-radius: 12px;
  font-weight: 950;
  font-size: 13px;
  border:1px solid var(--border);
  background:#fff;
  cursor:pointer;
  transition: transform var(--trans), border-color var(--trans), background var(--trans);
}
.btn-small:hover{ transform: translateY(-1px); border-color:#d6d3d1; background: rgba(15,23,42,.02); }

/* Orders list */
.orders{
  display:grid;
  gap: 12px;
}
.order-card{
  background:#fff;
  border:1px solid var(--border);
  border-radius: 16px;
  overflow:hidden;
  box-shadow: var(--shadow);
}
.order-summary{
  padding: 16px 16px;
  display:flex;
  justify-content:space-between;
  gap:12px;
  align-items:center;
  cursor:pointer;
  list-style:none;
}
.order-summary::-webkit-details-marker{ display:none; }
.order-left{
  display:flex;
  flex-direction:column;
  gap:6px;
}
.order-topline{
  display:flex;
  align-items:center;
  gap:10px;
  flex-wrap:wrap;
}
.order-id{
  font-weight: 950;
}
.order-meta{
  color: var(--muted);
  font-weight: 700;
  font-size: 13px;
}
.order-right{
  display:flex;
  align-items:center;
  gap:10px;
  flex-wrap:wrap;
}
.order-total{
  font-weight: 950;
  white-space:nowrap;
}
.chev{
  color: var(--muted);
  transition: transform var(--trans);
}
details[open] .chev{ transform: rotate(180deg); }

/* Status badge */
.badge{
  display:inline-flex;
  align-items:center;
  gap:7px;
  padding: 7px 10px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 950;
  text-transform: uppercase;
  border: 1px solid rgba(0,0,0,.06);
  white-space: nowrap;
}
.status-pending { background:#fff7ed; color:#c2410c; border-color:#ffedd5; }
.status-success { background:#f0fdf4; color:#15803d; border-color:#dcfce7; }
.status-blue    { background:#eff6ff; color:#1d4ed8; border-color:#dbeafe; }
.status-purple  { background:#faf5ff; color:#7e22ce; border-color:#f3e8ff; }
.status-danger  { background:#fef2f2; color:#b91c1c; border-color:#fee2e2; }
.status-gray    { background:#f1f5f9; color:#475569; border-color:#e2e8f0; }

.time{ display:block; font-size: 11px; color: var(--muted); font-weight: 650; margin-top: 2px; }

/* Items table */
.items-wrap{
  border-top: 1px solid rgba(231,229,228,.9);
  padding: 14px 16px 16px;
}
.items-table{
  width:100%;
  border-collapse:collapse;
}
.items-table th{
  text-align:left;
  font-size: 11px;
  font-weight: 950;
  text-transform: uppercase;
  letter-spacing: .75px;
  color: var(--muted);
  padding: 12px 10px;
  border-bottom: 1px solid rgba(231,229,228,.85);
}
.items-table td{
  padding: 14px 10px;
  border-bottom: 1px solid rgba(231,229,228,.65);
  vertical-align: middle;
  font-size: 14px;
}
.items-table tr:last-child td{ border-bottom:none; }

.prod{
  display:flex;
  align-items:center;
  gap: 12px;
  min-width: 220px;
}
.thumb{
  width: 52px;
  height: 52px;
  border-radius: 12px;
  border:1px solid var(--border);
  object-fit: cover;
  background:#f3f4f6;
}
.pname{ font-weight: 950; }
.pmeta{ color: var(--muted); font-size: 12px; font-weight: 700; margin-top: 2px; }

.mono{
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;
  font-weight: 900;
}

.btn-delete{
  background:#fff;
  border:1px solid #fee2e2;
  color:#b91c1c;
  padding: 9px 12px;
  border-radius: 12px;
  font-size: 12px;
  font-weight: 950;
  cursor:pointer;
  transition: transform var(--trans), background var(--trans);
}
.btn-delete:hover{ background:#fef2f2; transform: translateY(-1px); }
.lock{ color:#cbd5e1; }

/* Empty */
.empty{
  padding: 44px 20px;
  text-align:center;
  background:#fff;
  border:1px solid var(--border);
  border-radius: 16px;
  box-shadow: var(--shadow);
}
.empty h3{ margin:0 0 8px; font-family:'Playfair Display', serif; }
.empty p{ margin:0; color: var(--muted); font-weight:650; }
.empty a{ margin-top: 14px; display:inline-flex; }

/* Modal */
.modal-backdrop{
  position:fixed;
  inset:0;
  background: rgba(15,23,42,.6);
  z-index: 2000;
  display:none;
  justify-content:center;
  align-items:center;
  padding: 20px;
}
.modal-backdrop.active{ display:flex; }
.modal{
  background:#fff;
  width:100%;
  max-width: 440px;
  border-radius: 18px;
  border:1px solid rgba(231,229,228,.95);
  box-shadow: 0 25px 60px rgba(0,0,0,.22);
  padding: 22px;
}
.modal h3{ margin:0 0 8px; font-size: 16px; font-weight: 950; }
.modal p{ margin:0; color: var(--muted); font-weight:700; font-size: 13px; line-height: 1.6; }
.modal-actions{
  display:flex;
  gap:10px;
  justify-content:flex-end;
  margin-top: 14px;
}
.btn-cancel{
  background:#fff;
  border:1px solid var(--border);
  padding: 10px 14px;
  border-radius: 12px;
  font-weight: 950;
  cursor:pointer;
}
.btn-confirm{
  background:#dc2626;
  border:1px solid #dc2626;
  color:#fff;
  padding: 10px 14px;
  border-radius: 12px;
  font-weight: 950;
  cursor:pointer;
}
.btn-confirm:hover{ filter: brightness(1.05); }

/* Responsive */
@media (max-width: 980px){
  .nav-links-top{ display:none; }
}
@media (max-width: 780px){
  .items-table th:nth-child(3),
  .items-table td:nth-child(3){
    display:none; /* hide unit price on small screens */
  }
}
@media (max-width: 620px){
  .items-table th:nth-child(5),
  .items-table td:nth-child(5){
    display:none; /* hide status on very small screens */
  }
}

/* Reduce motion */
@media (prefers-reduced-motion: reduce){
  *{ transition:none !important; animation:none !important; }
}
</style>
</head>
<body>

<!-- Topbar -->
<div class="topbar" id="topbar" role="region" aria-label="Store announcement">
  <div class="container topbar-inner">
    <div class="pill"><i class="fa-solid fa-truck-fast"></i> Dispatch in 24–48h • Handmade in Nepal</div>
    <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
      <a class="pill" href="tel:+9779840151586"><i class="fa-solid fa-phone"></i> +977-9840151586</a>
      <a class="pill" href="mailto:RimpocheArunaHandicraft@gmail.com"><i class="fa-solid fa-envelope"></i> Email</a>
    </div>
  </div>
</div>

<header class="header-main" id="siteHeader">
  <div class="container">
    <div class="header-inner">
      <a class="brand" href="index.php" aria-label="Home">
        <img src="rimpoche_logo.png" class="logo" alt="Handicraft Store" onerror="this.src='assets/no-image.png';">
        <div>
          <h1>Rimpoche Aruna Handicraft</h1>
          <small>My Orders</small>
        </div>
      </a>

      <nav class="nav-links-top" aria-label="Primary">
        <a href="index.php#products">Products</a>
        <a href="my_orders.php">My Orders</a>
        <a href="index.php#visit">Visit</a>
        <a href="index.php#contact">Contact</a>
      </nav>

      <div class="nav-actions-top">
        <a class="btn btn-outline cart-chip" href="cart.php" aria-label="Cart">
          <i class="fa-solid fa-bag-shopping"></i> Cart
          <?php if($cartCount > 0): ?>
            <span class="cart-badge"><?= (int)$cartCount ?></span>
          <?php endif; ?>
        </a>

        <span class="user-pill" title="Signed-in user"><i class="fa-solid fa-user"></i> <?= h($userName) ?></span>

        <a class="btn btn-outline" href="logout.php"><i class="fa-solid fa-right-from-bracket"></i> Logout</a>
      </div>
    </div>
  </div>
</header>

<main class="main container">

  <?php if($flash !== ''): ?>
    <div class="flash"><i class="fa-solid fa-circle-check"></i> <?= h($flash) ?></div>
  <?php endif; ?>

  <div class="header-row">
    <div>
      <h2 class="h-title">Your Order History</h2>
      <p class="h-sub">Search orders, track status, and manage pending items.</p>
    </div>

    <?php if(!empty($ordersList)): ?>
      <div class="stats" aria-label="Order statistics">
        <div class="stat">
          <div class="k">Orders</div>
          <div class="v"><?= (int)$orderCount ?></div>
        </div>
        <div class="stat">
          <div class="k">Items Pending</div>
          <div class="v"><?= (int)$pendingCount ?></div>
        </div>
        <div class="stat">
          <div class="k">Total Spent</div>
          <div class="v">Rs. <?= number_format((float)$totalSpent, 0) ?></div>
        </div>
      </div>
    <?php endif; ?>
  </div>

  <div class="toolbar" aria-label="Filters">
    <div class="search">
      <i class="fa-solid fa-magnifying-glass"></i>
      <input id="searchInput" class="input" type="text" placeholder="Search by product name or Order ID...">
    </div>

    <div style="min-width:220px;">
      <select id="statusFilter" class="select" aria-label="Status filter">
        <option value="">All Statuses</option>
        <option value="PENDING">Pending</option>
        <option value="CONFIRMED">Confirmed</option>
        <option value="SHIPPED">Shipped</option>
        <option value="DELIVERED">Delivered</option>
        <option value="CANCELLED">Cancelled</option>
      </select>
    </div>

    <div class="toolbar-right">
      <div class="mini" id="resultsCount"></div>
      <button type="button" class="btn-small" id="expandAll"><i class="fa-solid fa-plus"></i> Expand</button>
      <button type="button" class="btn-small" id="collapseAll"><i class="fa-solid fa-minus"></i> Collapse</button>
    </div>
  </div>

  <?php if(empty($ordersList)): ?>
    <div class="empty">
      <h3>No orders yet</h3>
      <p>Start shopping to support artisans.</p>
      <a class="btn btn-outline" href="index.php#products"><i class="fa-solid fa-bag-shopping"></i> Browse Products</a>
    </div>
  <?php else: ?>
    <section class="orders" id="ordersList" aria-label="Orders list">
      <?php foreach($ordersList as $idx => $o):
        $oid = (int)$o['order_id'];
        $orderStatus = strtoupper((string)$o['order_status']);
        $meta = status_meta($orderStatus);
        $orderTotal = (float)($o['total_amount'] ?? 0);

        // Build a search blob for this order (order id + payment + statuses + product names)
        $names = [];
        foreach ($o['items'] as $it) { $names[] = (string)$it['product_name']; }
        $searchBlob = strtolower('#'.$oid.' '.$o['payment_method'].' '.$orderStatus.' '.implode(' ', $names));
      ?>
      <details class="order-card" data-search="<?= h($searchBlob) ?>" data-status="<?= h($orderStatus) ?>" <?= $idx === 0 ? 'open' : '' ?>>
        <summary class="order-summary">
          <div class="order-left">
            <div class="order-topline">
              <span class="order-id">Order #<?= (int)$oid ?></span>

              <span class="badge <?= h($meta['cls']) ?>">
                <i class="fa-solid <?= h($meta['icon']) ?>"></i> <?= h($meta['label']) ?>
              </span>

              <span class="order-meta">Payment: <?= h((string)$o['payment_method']) ?></span>
            </div>

            <div class="order-meta">
              Placed: <?= pretty_date((string)$o['created_at']) ?>
            </div>
          </div>

          <div class="order-right">
            <div class="order-total">Rs. <?= number_format($orderTotal, 0) ?></div>

            <button type="button" class="btn-small" data-copy="<?= (int)$oid ?>" aria-label="Copy order ID">
              <i class="fa-regular fa-copy"></i> Copy ID
            </button>

            <i class="fa-solid fa-chevron-down chev" aria-hidden="true"></i>
          </div>
        </summary>

        <div class="items-wrap">
          <table class="items-table" aria-label="Order items">
            <thead>
              <tr>
                <th style="width:44%;">Product</th>
                <th style="width:10%;">Qty</th>
                <th style="width:16%;">Unit</th>
                <th style="width:16%;">Line Total</th>
                <th style="width:14%;">Status</th>
                <th style="width:1%; text-align:right;">Action</th>
              </tr>
            </thead>
            <tbody>
              <?php foreach($o['items'] as $it):
                $isPending = (strtoupper((string)$it['status']) === 'PENDING');
                $itemMeta = status_meta((string)$it['status']);
                $img = safe_image_src($it['product_image'] ?? '');
              ?>
              <tr>
                <td>
                  <div class="prod">
                    <img
                      src="<?= h($img) ?>"
                      class="thumb"
                      alt="Product"
                      onerror="this.onerror=null;this.src='assets/no-image.png';"
                    >
                    <div>
                      <div class="pname"><?= h((string)$it['product_name']) ?></div>
                      <div class="pmeta">Order #<?= (int)$oid ?></div>
                    </div>
                  </div>
                </td>

                <td class="mono">x <?= (int)$it['quantity'] ?></td>
                <td class="mono">Rs. <?= number_format((float)$it['unit_price'], 0) ?></td>
                <td class="mono">Rs. <?= number_format((float)$it['line_total'], 0) ?></td>

                <td>
                  <span class="badge <?= h($itemMeta['cls']) ?>">
                    <i class="fa-solid <?= h($itemMeta['icon']) ?>"></i> <?= h($itemMeta['label']) ?>
                  </span>
                </td>

                <td style="text-align:right;">
                  <?php if($isPending && $orderStatus === 'PENDING'): ?>
                    <button
                      type="button"
                      class="btn-delete"
                      onclick="openDeleteModal(<?= (int)$it['item_id'] ?>, '<?= h((string)$it['product_name']) ?>')"
                    >
                      <i class="fa-solid fa-trash"></i> Delete
                    </button>
                  <?php else: ?>
                    <i class="fa-solid fa-lock lock" title="Locked"></i>
                  <?php endif; ?>
                </td>
              </tr>
              <?php endforeach; ?>
            </tbody>
          </table>

          <div style="margin-top:12px; color:var(--muted); font-weight:700; font-size:13px;">
            <i class="fa-solid fa-shield-halved"></i>
            You can delete items only while the order is <strong>PENDING</strong>.
          </div>
        </div>
      </details>
      <?php endforeach; ?>
    </section>
  <?php endif; ?>

</main>

<!-- Delete Modal -->
<div id="deleteModal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="modalTitle">
  <div class="modal">
    <h3 id="modalTitle">Delete item?</h3>
    <p>Remove <strong id="modalItemName">this item</strong> from your pending order?</p>

    <form method="POST" style="margin-top:14px;">
      <input type="hidden" name="csrf_token" value="<?= h($csrf) ?>">
      <input type="hidden" name="item_id" id="modalItemId" value="">
      <div class="modal-actions">
        <button type="button" class="btn-cancel" onclick="closeModal()">Cancel</button>
        <button type="submit" name="delete_item" value="1" class="btn-confirm">Yes, Delete</button>
      </div>
    </form>
  </div>
</div>

<script>
/* Layout offsets (professional: no overlap even if sizes change) */
function updateOffsets(){
  const topbar = document.getElementById('topbar');
  const header = document.getElementById('siteHeader');
  const tbH = topbar ? Math.ceil(topbar.getBoundingClientRect().height) : 0;
  const hdH = header ? Math.ceil(header.getBoundingClientRect().height) : 0;
  document.documentElement.style.setProperty('--topbar-h', tbH + 'px');
  document.documentElement.style.setProperty('--header-h', hdH + 'px');
  document.documentElement.style.setProperty('--app-offset', (tbH + hdH) + 'px');
}
function updateHeaderShadow(){
  const header = document.getElementById('siteHeader');
  if(!header) return;
  header.classList.toggle('scrolled', window.scrollY > 10);
}

/* Filters */
const searchInput = document.getElementById('searchInput');
const statusFilter = document.getElementById('statusFilter');
const orders = Array.from(document.querySelectorAll('#ordersList details.order-card'));
const resultsCount = document.getElementById('resultsCount');

function applyFilters(){
  const q = (searchInput?.value || '').trim().toLowerCase();
  const s = (statusFilter?.value || '').trim().toUpperCase();

  let shown = 0;
  orders.forEach(card => {
    const blob = (card.getAttribute('data-search') || '');
    const st = (card.getAttribute('data-status') || '');

    const okSearch = !q || blob.includes(q);
    const okStatus = !s || st === s;

    const show = okSearch && okStatus;
    card.style.display = show ? '' : 'none';
    if(show) shown++;
  });

  if(resultsCount){
    resultsCount.textContent = `${shown} order${shown===1?'':'s'} shown`;
  }
}

searchInput?.addEventListener('input', applyFilters);
statusFilter?.addEventListener('change', applyFilters);

/* Expand/collapse all */
document.getElementById('expandAll')?.addEventListener('click', ()=>{
  orders.forEach(d => { if(d.style.display !== 'none') d.open = true; });
});
document.getElementById('collapseAll')?.addEventListener('click', ()=>{
  orders.forEach(d => d.open = false);
});

/* Copy order id */
document.addEventListener('click', async (e)=>{
  const btn = e.target.closest('button[data-copy]');
  if(!btn) return;
  const id = btn.getAttribute('data-copy') || '';
  try{
    await navigator.clipboard.writeText(String(id));
    btn.innerHTML = '<i class="fa-solid fa-check"></i> Copied';
    setTimeout(()=> btn.innerHTML = '<i class="fa-regular fa-copy"></i> Copy ID', 1200);
  }catch(err){
    alert('Copy failed. Order ID: ' + id);
  }
});

/* Modal */
const modal = document.getElementById('deleteModal');
const modalItemId = document.getElementById('modalItemId');
const modalItemName = document.getElementById('modalItemName');

function openDeleteModal(id, name){
  modalItemId.value = id;
  modalItemName.textContent = name;
  modal.classList.add('active');
  document.body.style.overflow = 'hidden';
}

function closeModal(){
  modal.classList.remove('active');
  document.body.style.overflow = '';
}

modal?.addEventListener('click', (e) => {
  if (e.target === modal) closeModal();
});

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && modal.classList.contains('active')) closeModal();
});

/* Init */
updateOffsets();
updateHeaderShadow();
applyFilters();

window.addEventListener('resize', updateOffsets, { passive:true });
window.addEventListener('scroll', updateHeaderShadow, { passive:true });

if (document.fonts && document.fonts.ready) {
  document.fonts.ready.then(updateOffsets).catch(()=>{});
}
</script>

</body>
</html>

