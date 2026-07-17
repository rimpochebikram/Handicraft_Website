<?php
declare(strict_types=1);

session_start();
require_once __DIR__ . "/connection.php";

/* ===========================
   DB safety
=========================== */
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

if (!isset($con) || !($con instanceof mysqli)) {
  http_response_code(500);
  exit('Database connection not available.');
}

$con->set_charset('utf8mb4');

/* ===========================
   Helpers
=========================== */
function h($s): string { return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }

function cart_count(): int {
  return (isset($_SESSION['cart']) && is_array($_SESSION['cart']))
    ? (int)array_sum(array_map('intval', $_SESSION['cart']))
    : 0;
}

/**
 * Check if a column exists (robust across schema differences)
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

/* ===========================
   Validate order_id FIRST
=========================== */
$orderId = (int)($_GET['order_id'] ?? 0);
if ($orderId <= 0) {
  header("Location: cart.php");
  exit;
}

/* ===========================
   Login Required (preserve order_id)
=========================== */
if (!isset($_SESSION['user_id'])) {
  $redirect = 'confirm_purchase.php?order_id=' . $orderId;
  $_SESSION['redirect_after_login'] = $redirect;
  header("Location: Userlogin.php?mode=login&redirect=" . urlencode($redirect));
  exit;
}
$userId = (int)$_SESSION['user_id'];

/* ===========================
   Header cart badge
=========================== */
$cartCount = cart_count();

/* ===========================
   Fetch order (must belong to user)
   NOTE: added admin_alert_sent
=========================== */
$stmtO = $con->prepare("
  SELECT id, user_id, order_number, full_name, email, phone, address, notes,
         payment_method, total_amount, status, created_at, admin_alert_sent
  FROM orders
  WHERE id = ? AND user_id = ?
  LIMIT 1
");
$stmtO->bind_param("ii", $orderId, $userId);
$stmtO->execute();
$order = $stmtO->get_result()->fetch_assoc();
$stmtO->close();

if (!$order) {
  header("Location: my_orders.php");
  exit;
}

/* ===========================
   Fetch order items (SAFE ORDER BY whitelist)
=========================== */
$orderBy = "product_name ASC";
if (column_exists($con, 'order_items', 'id')) {
  $orderBy = "id ASC";
} elseif (column_exists($con, 'order_items', 'product_id')) {
  $orderBy = "product_id ASC";
}
// Whitelist just in case:
$allowedOrderBy = [
  "product_name ASC",
  "id ASC",
  "product_id ASC",
];
if (!in_array($orderBy, $allowedOrderBy, true)) {
  $orderBy = "product_name ASC";
}

$stmtI = $con->prepare("
  SELECT product_name, unit_price, quantity, line_total
  FROM order_items
  WHERE order_id = ?
  ORDER BY $orderBy
");
$stmtI->bind_param("i", $orderId);
$stmtI->execute();
$resI = $stmtI->get_result();

$items = [];
while ($row = $resI->fetch_assoc()) {
  $items[] = $row;
}
$stmtI->close();

/* ===========================
   SEND ADMIN EMAIL (ONLY ONCE)
   Put PHPMailer config in includes/smtp_config.php
   and email function in includes/mailer.php
=========================== */
if (isset($order['admin_alert_sent']) && (int)$order['admin_alert_sent'] === 0) {
  // If these files are missing, PHP will throw an error (that’s okay during setup)
  require_once __DIR__ . "/includes/mailer.php";

  $sent = sendAdminOrderAlert($order, $items);

  if ($sent) {
    $stmtU = $con->prepare("UPDATE orders SET admin_alert_sent = 1 WHERE id = ? AND user_id = ? LIMIT 1");
    $stmtU->bind_param("ii", $orderId, $userId);
    $stmtU->execute();
    $stmtU->close();
  }
}

/* ===========================
   Date formatting (safe)
=========================== */
$createdAt = (string)($order['created_at'] ?? '');
$createdNice = $createdAt !== '' ? $createdAt : '-';
try {
  if ($createdAt !== '') {
    $dt = new DateTime($createdAt);
    $createdNice = $dt->format('M d, Y · h:i A');
  }
} catch (Throwable $e) {
  // keep raw
}

/* ===========================
   Status styling
=========================== */
$statusRaw = (string)($order['status'] ?? 'CONFIRMED');
$status = strtoupper(trim($statusRaw));
$statusClass = 'ok';
if (stripos($status, 'CANCEL') !== false) $statusClass = 'bad';
elseif (stripos($status, 'PEND') !== false) $statusClass = 'warn';

// Safer fallbacks for possibly NULL columns:
$paymentMethod = trim((string)($order['payment_method'] ?? ''));
if ($paymentMethod === '') $paymentMethod = '—';

$fullName = trim((string)($order['full_name'] ?? ''));
if ($fullName === '') $fullName = '—';

$phone = trim((string)($order['phone'] ?? ''));
if ($phone === '') $phone = '—';

$address = trim((string)($order['address'] ?? ''));
if ($address === '') $address = '—';

?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />

  <!-- Favicon -->
  <link rel="icon" href="rimpoche_logo.png" type="image/png">
  <link rel="apple-touch-icon" href="rimpoche_logo.png">
  <link rel="manifest" href="site.webmanifest">
  <meta name="theme-color" content="#0f172a">

  <title>Order Confirmed | Handicraft Store</title>

  <link href="https://fonts.googleapis.com/css2?family=Cormorant+Garamond:wght@600&family=Inter:wght@300;400;500;600;700&display=swap" rel="stylesheet">
  <link href="https://fonts.googleapis.com/css2?family=Playfair+Display:wght@600;700&display=swap" rel="stylesheet">
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">

<style>
:root{
  --brand:#121212;
  --accent:#b58d3d;
  --bg:#fbfaf7;
  --card:#ffffff;
  --text:#111827;
  --muted:#6b7280;
  --border:#e7e5e4;
  --radius:14px;
  --shadow: 0 10px 30px rgba(0,0,0,.06);
  --shadow-soft: 0 6px 18px rgba(0,0,0,.05);
  --success:#059669;
  --danger:#b91c1c;
  --warn:#b45309;
}

*{box-sizing:border-box}
body{
  margin:0;
  font-family: 'Inter', sans-serif;
  background:
    radial-gradient(1200px 500px at 20% -10%, rgba(181,141,61,.10), transparent 60%),
    radial-gradient(900px 450px at 90% 0%, rgba(0,0,0,.06), transparent 55%),
    var(--bg);
  color:var(--text);
  line-height:1.55;
}

/* Header */
.header-main{
  position: sticky;
  top:0;
  z-index: 1000;
  background: rgba(255,255,255,.88);
  border-bottom: 1px solid rgba(231,229,228,.9);
}
@supports ((-webkit-backdrop-filter: blur(12px)) or (backdrop-filter: blur(12px))) {
  .header-main{
    background: rgba(255,255,255,.75);
    -webkit-backdrop-filter: blur(12px);
    backdrop-filter: blur(12px);
  }
}
.container{
  max-width: 1200px;
  margin: 0 auto;
  padding: 0 20px;
}
.header-inner{
  display:flex;
  align-items:center;
  justify-content:space-between;
  gap:18px;
  padding:14px 0;
  flex-wrap: wrap;
}
.brand{
  display:flex;
  align-items:center;
  gap:12px;
  text-decoration:none;
  color: inherit;
  min-width: 240px;
}
.logo{ width:40px; height:40px; object-fit:contain; }
.brand h1{
  font-family: "Playfair Display", serif;
  font-size: 22px;
  letter-spacing:.4px;
  margin: 0;
  line-height: 1.1;
}
.brand small{
  display:block;
  color: var(--muted);
  font-weight:600;
  font-size:12px;
  margin-top:-2px;
}
.nav-links-top{
  display:flex;
  align-items:center;
  gap:10px;
  flex-wrap: wrap;
}
.nav-links-top a{
  text-decoration:none;
  color: var(--text);
  font-weight: 700;
  font-size: 13px;
  padding: 9px 12px;
  border-radius: 10px;
  transition: .2s ease;
}
.nav-links-top a:hover{ background: rgba(0,0,0,.04); }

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
  border-radius: 10px;
  text-decoration:none;
  font-weight:700;
  font-size:13px;
  border: 1px solid transparent;
  transition: .15s ease;
  user-select:none;
  cursor:pointer;
}
.btn-outline{
  background:#fff;
  border-color: var(--border);
  color: var(--text);
  box-shadow: 0 1px 0 rgba(0,0,0,.02);
}
.btn-outline:hover{ border-color:#d6d3d1; transform: translateY(-1px); }
.user-pill{
  display:inline-flex;
  align-items:center;
  gap:8px;
  padding: 10px 12px;
  border-radius: 999px;
  background:#fff;
  border:1px solid var(--border);
  font-weight:700;
  font-size:13px;
}

/* Layout */
.wrap{
  max-width: 1200px;
  margin: 26px auto;
  padding: 0 20px 60px;
  display:grid;
  grid-template-columns: 1fr 420px;
  gap: 22px;
}
@media (max-width: 992px){
  .wrap{ grid-template-columns:1fr; }
  .side{ order:-1; }
  .nav-links-top{ display:none; }
}
@media (max-width: 520px){
  .header-inner{ gap:10px; }
  .brand{ min-width: unset; }
}
.card{
  background: rgba(255,255,255,.95);
  border:1px solid rgba(231,229,228,.95);
  border-radius: var(--radius);
  box-shadow: var(--shadow-soft);
  overflow:hidden;
}
.card-pad{ padding: 22px; }

.title{
  margin:0;
  font-family: 'Cormorant Garamond', serif;
  font-size: 32px;
  display:flex;
  align-items:center;
  gap:10px;
  letter-spacing:.2px;
}
.sub{
  margin:6px 0 0 0;
  color: var(--muted);
  font-size: 13px;
  font-weight:600;
}

.badge{
  display:inline-flex;
  align-items:center;
  gap:8px;
  padding: 9px 12px;
  border-radius: 999px;
  font-size: 12px;
  font-weight:800;
  border: 1px solid var(--border);
  background:#fff;
}
.badge.ok{ border-color: rgba(5,150,105,.25); background: rgba(5,150,105,.10); color: #065f46; }
.badge.warn{ border-color: rgba(180,83,9,.25); background: rgba(180,83,9,.10); color: #7c2d12; }
.badge.bad{ border-color: rgba(185,28,28,.25); background: rgba(185,28,28,.10); color: #7f1d1d; }

.kv{
  display:flex;
  justify-content:space-between;
  gap:12px;
  padding: 10px 0;
  border-bottom: 1px dashed rgba(231,229,228,.95);
}
.kv:last-child{ border-bottom:none; }
.k{ color: var(--muted); font-weight:700; font-size: 13px; }
.v{
  font-weight:800;
  text-align:right;
  max-width: 64%;
  word-break: break-word;
}
@media (max-width: 620px){
  .kv{ flex-direction: column; }
  .v{ text-align:left; max-width:100%; }
}

.table{
  width:100%;
  border-collapse: collapse;
  margin-top: 10px;
  table-layout: fixed; /* prevent overflow */
}
.table th,.table td{
  padding: 12px;
  border-bottom: 1px solid rgba(231,229,228,.9);
  text-align:left;
  vertical-align: top;
}
.table th{
  font-size: 12px;
  color: var(--muted);
  text-transform: uppercase;
  letter-spacing: .7px;
}
.table td:first-child{
  word-break: break-word;
}
.table td:nth-child(2),
.table td:nth-child(3),
.table td:nth-child(4){
  white-space: nowrap;
}
@media (max-width: 620px){
  .table th:nth-child(2), .table th:nth-child(3),
  .table td:nth-child(2), .table td:nth-child(3){ display:none; }
}

.total{
  display:flex;
  justify-content:space-between;
  align-items:center;
  margin-top: 14px;
  padding-top: 14px;
  border-top: 1px solid rgba(231,229,228,.9);
  font-size: 16px;
}
.price{ font-weight:800; color: var(--accent); }

.actions{
  display:flex;
  gap:10px;
  flex-wrap: wrap;
  margin-top: 14px;
}
.btn-primary{
  background: linear-gradient(180deg, #1b1b1b, #0f0f0f);
  color:#fff;
  border: 1px solid rgba(255,255,255,.08);
}
.btn-primary:hover{ transform: translateY(-1px); filter: brightness(1.05); }

.small-note{
  margin-top: 14px;
  color: var(--muted);
  font-weight:600;
  font-size: 12px;
  line-height: 1.55;
}

.side .card + .card{ margin-top: 14px; }
.pill{
  display:inline-flex;
  align-items:center;
  gap:8px;
  padding: 8px 10px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: #fff;
  font-size: 12px;
  font-weight:700;
  color: var(--muted);
}

@media print{
  .header-main, .actions, .nav-links-top, .nav-actions-top { display:none !important; }
  body{ background:#fff; }
  .wrap{ grid-template-columns: 1fr; padding:0; margin:0; }
  .card{ box-shadow:none; }
}
</style>
</head>

<body>

<header class="header-main">
  <div class="container">
    <div class="header-inner">
      <a class="brand" href="index.php">
        <img src="rimpoche_logo.png" class="logo" alt="Handicraft Store">
        <div>
          <h1>Rimpoche Aruna Handicraft</h1>
        </div>
      </a>

      <nav class="nav-links-top">
        <a href="index.php#products">Products</a>
        <a href="my_orders.php">My Orders</a>
        <a href="index.php#about">About</a>
        <a href="index.php#contact">Contact</a>
      </nav>

      <div class="nav-actions-top">
        <a class="btn btn-outline" href="cart.php" style="position:relative;">
          <i class="fa fa-shopping-cart"></i> Cart
          <?php if($cartCount > 0): ?>
            <span style="position:absolute;top:-6px;right:-6px;background:var(--accent);color:#fff;font-size:11px;font-weight:800;padding:2px 7px;border-radius:999px;">
              <?= (int)$cartCount ?>
            </span>
          <?php endif; ?>
        </a>

        <span class="user-pill"><i class="fa fa-user"></i> <?= h((string)($_SESSION['user_name'] ?? 'User')) ?></span>
        <a class="btn btn-outline" href="logout.php"><i class="fa fa-right-from-bracket"></i> Logout</a>
      </div>
    </div>
  </div>
</header>

<main class="wrap">

  <section>
    <div class="card">
      <div class="card-pad" style="display:flex; justify-content:space-between; align-items:flex-start; gap:14px; flex-wrap:wrap;">
        <div>
          <h2 class="title"><i class="fa fa-circle-check" style="color:var(--success)"></i> Order Confirmed</h2>
          <p class="sub">Thank you! Your order has been placed successfully.</p>
        </div>

        <span class="badge <?= h($statusClass) ?>">
          <i class="fa fa-shield-halved"></i>
          <?= h($status) ?>
        </span>
      </div>

      <div class="card-pad" style="padding-top:0;">
        <div class="kv">
          <div class="k">Order</div>
          <div class="v">
            <?php if(!empty($order['order_number'])): ?>
              <?= h((string)$order['order_number']) ?>
            <?php else: ?>
              #<?= (int)$order['id'] ?>
            <?php endif; ?>
          </div>
        </div>

        <div class="kv">
          <div class="k">Placed on</div>
          <div class="v"><?= h($createdNice) ?></div>
        </div>

        <div class="kv">
          <div class="k">Payment method</div>
          <div class="v"><?= h($paymentMethod) ?></div>
        </div>

        <div class="kv">
          <div class="k">Recipient</div>
          <div class="v"><?= h($fullName) ?></div>
        </div>

        <div class="kv">
          <div class="k">Phone</div>
          <div class="v"><?= h($phone) ?></div>
        </div>

        <div class="kv">
          <div class="k">Address</div>
          <div class="v"><?= h($address) ?></div>
        </div>

        <?php if (trim((string)($order['notes'] ?? '')) !== ''): ?>
          <div class="kv">
            <div class="k">Notes</div>
            <div class="v"><?= h((string)$order['notes']) ?></div>
          </div>
        <?php endif; ?>

        <h3 style="margin:18px 0 8px 0; font-family:'Playfair Display',serif;">Items</h3>

        <?php if (count($items) === 0): ?>
          <div class="small-note">
            <i class="fa fa-triangle-exclamation" style="color:var(--warn)"></i>
            No items were found for this order. If this is unexpected, please contact support.
          </div>
        <?php else: ?>
          <table class="table" aria-label="Order items">
            <thead>
              <tr>
                <th>Product</th>
                <th style="width:120px;">Price</th>
                <th style="width:90px;">Qty</th>
                <th style="width:140px;">Total</th>
              </tr>
            </thead>
            <tbody>
              <?php foreach ($items as $it): ?>
                <tr>
                  <td style="font-weight:700;"><?= h((string)($it['product_name'] ?? '')) ?></td>
                  <td>Rs. <?= number_format((float)($it['unit_price'] ?? 0), 0) ?></td>
                  <td><?= (int)($it['quantity'] ?? 0) ?></td>
                  <td class="price">Rs. <?= number_format((float)($it['line_total'] ?? 0), 0) ?></td>
                </tr>
              <?php endforeach; ?>
            </tbody>
          </table>
        <?php endif; ?>

        <div class="total">
          <div style="font-weight:800;">Total Payable</div>
          <div class="price">Rs. <?= number_format((float)($order['total_amount'] ?? 0), 0) ?></div>
        </div>

        <div class="actions">
          <a class="btn btn-primary" href="my_orders.php"><i class="fa fa-box"></i> View My Orders</a>
          <a class="btn btn-outline" href="index.php#products"><i class="fa fa-bag-shopping"></i> Continue Shopping</a>
          <button class="btn btn-outline" type="button" onclick="window.print()">
            <i class="fa fa-print"></i> Print Receipt
          </button>
        </div>

        <div class="small-note">
          <i class="fa fa-circle-info" style="color:var(--accent)"></i>
          Keep your order number for reference. If you need help, contact support with your order number.
        </div>
      </div>
    </div>
  </section>

  <aside class="side">
    <div class="card">
      <div class="card-pad">
        <div style="font-weight:800; font-size:14px; margin-bottom:10px;">What happens next?</div>
        <div class="pill"><i class="fa fa-bell"></i> We’ll verify your order</div>
        <div style="height:8px;"></div>
        <div class="pill"><i class="fa fa-truck"></i> Your order will be shipped</div>
        <div style="height:8px;"></div>
        <div class="pill"><i class="fa fa-phone"></i> We may call for confirmation</div>

        <div class="small-note" style="padding:0; margin-top:12px;">
          Delivery time depends on your location. Please keep your phone reachable.
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-pad">
        <div style="font-weight:800; font-size:14px; margin-bottom:8px;">Need to update details?</div>
        <div class="small-note" style="padding:0;">
          If you entered wrong address/phone, contact support immediately with your order number.
        </div>

        <div class="actions" style="margin-top:12px;">
          <a class="btn btn-outline" href="index.php#contact"><i class="fa fa-headset"></i> Contact Support</a>
          <a class="btn btn-outline" href="cart.php"><i class="fa fa-cart-shopping"></i> Back to Cart</a>
        </div>
      </div>
    </div>
  </aside>

</main>

</body>
</html>


