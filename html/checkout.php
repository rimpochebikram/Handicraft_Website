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
  SAFER SESSION COOKIE (must be before session_start)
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
  Helpers
============================================================================= */
function h($s): string { return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }

function column_exists(mysqli $con, string $table, string $column): bool {
  $table  = $con->real_escape_string($table);
  $column = $con->real_escape_string($column);
  $res = $con->query("SHOW COLUMNS FROM `$table` LIKE '$column'");
  return $res && $res->num_rows > 0;
}

function clamp_int(int $v, int $min, int $max): int {
  if ($v < $min) return $min;
  if ($v > $max) return $max;
  return $v;
}

function safe_image_src(?string $src): string {
  $src = trim((string)$src);
  if ($src === '' || preg_match('~^\s*(javascript:|data:)~i', $src)) return 'assets/no-image.png';
  if (strpos($src, '..') !== false) return 'assets/no-image.png';
  $isHttp = (bool)preg_match('~^https?://~i', $src);
  $isRelative = (bool)preg_match('~^[a-zA-Z0-9_\-./]+$~', $src);
  return ($isHttp || $isRelative) ? $src : 'assets/no-image.png';
}

/* =============================================================================
  CSRF Protection
============================================================================= */
if (empty($_SESSION['csrf_token']) || !is_string($_SESSION['csrf_token'])) {
  $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
$csrf = (string)$_SESSION['csrf_token'];

function csrf_validate(string $token): bool {
  $sess = (string)($_SESSION['csrf_token'] ?? '');
  return $sess !== '' && hash_equals($sess, $token);
}

/* =============================================================================
  ✅ BUY NOW MODE (single product checkout)
============================================================================= */
$mode = (string)($_GET['mode'] ?? '');

if ($mode === 'buynow') {
  $pidFromGet = (int)($_GET['pid'] ?? 0);
  $qtyFromGet = clamp_int((int)($_GET['qty'] ?? 1), 1, 99);

  if ($pidFromGet > 0) {
    $_SESSION['buy_now'] = [
      'pid' => $pidFromGet,
      'qty' => $qtyFromGet,
    ];
  }
}

/* =============================================================================
  Auth Check (DO NOT CHANGE REDIRECTION)
============================================================================= */
if (!isset($_SESSION['user_id'])) {
  $redirect = 'checkout.php';
  if (!empty($_SERVER['QUERY_STRING'])) {
    $redirect .= '?' . $_SERVER['QUERY_STRING'];
  }
  $_SESSION['redirect_after_login'] = $redirect;

  header("Location: Userlogin.php?mode=login&redirect=" . urlencode($redirect));
  exit;
}

/* =============================================================================
  BUY NOW SESSION READ
============================================================================= */
$isBuyNowCheckout = false;
$buyNow = null;

if ($mode === 'buynow' && isset($_SESSION['buy_now']) && is_array($_SESSION['buy_now'])) {
  $pid = (int)($_SESSION['buy_now']['pid'] ?? 0);
  $qty = clamp_int((int)($_SESSION['buy_now']['qty'] ?? 1), 1, 99);

  if ($pid > 0) {
    $buyNow = ['pid' => $pid, 'qty' => $qty];
    $isBuyNowCheckout = true;
  }
}

/* =============================================================================
  Fetch Logged-in User (prefill + email)
============================================================================= */
$uid = (int)$_SESSION['user_id'];

$stmtU = $con->prepare("SELECT full_name, email FROM userlogin WHERE id = ? LIMIT 1");
$stmtU->bind_param("i", $uid);
$stmtU->execute();
$userRow = $stmtU->get_result()->fetch_assoc() ?: [];
$stmtU->close();

$accountName  = trim((string)($userRow['full_name'] ?? ''));
$accountEmail = trim((string)($userRow['email'] ?? ''));

/* =============================================================================
  Cart Badge Count (ALWAYS from real cart, not buy-now)
============================================================================= */
$cartSession = $_SESSION['cart'] ?? [];
if (!is_array($cartSession)) $cartSession = [];
$cartCount = (int)array_sum(array_map('intval', $cartSession));

$userDisplayName = (string)(
  $_SESSION['user_name']
  ?? $_SESSION['full_name']
  ?? $accountName
  ?? 'User'
);

/* =============================================================================
  Cart used for checkout:
============================================================================= */
$cart = [];
if ($isBuyNowCheckout && $buyNow) {
  $cart = [$buyNow['pid'] => $buyNow['qty']];
} else {
  $cart = (is_array($_SESSION['cart'] ?? null)) ? $_SESSION['cart'] : [];
}

/* =============================================================================
  Cart validation (keep same redirects)
============================================================================= */
if (!$isBuyNowCheckout && empty($cart)) {
  header("Location: cart.php");
  exit;
}
if ($isBuyNowCheckout && empty($cart)) {
  header("Location: index.php#products");
  exit;
}

/* =============================================================================
  Normalize cart (keys + qty)
============================================================================= */
$norm = [];
foreach ($cart as $k => $v) {
  $pid = (int)$k;
  if ($pid <= 0) continue;
  $norm[$pid] = clamp_int((int)$v, 1, 99);
}
$cart = $norm;

/* =============================================================================
  Load checkout items (DB -> items + totals)
============================================================================= */
function load_checkout_items(mysqli $con, array $cart): array {
  $ids = array_values(array_unique(array_filter(array_map('intval', array_keys($cart)))));
  if (count($ids) === 0) {
    return ['items' => [], 'subtotal' => 0.0, 'shipping' => 0.0, 'grandTotal' => 0.0, 'missing' => []];
  }

  $hasIsActive = column_exists($con, 'products', 'is_active');

  $placeholders = implode(',', array_fill(0, count($ids), '?'));
  $sql = "SELECT id, name, price, image FROM products WHERE id IN ($placeholders)";
  if ($hasIsActive) $sql .= " AND is_active = 1";

  $stmt = $con->prepare($sql);
  $types = str_repeat('i', count($ids));
  $stmt->bind_param($types, ...$ids);
  $stmt->execute();
  $res = $stmt->get_result();

  $found = [];
  while ($row = $res->fetch_assoc()) {
    $found[(int)$row['id']] = $row;
  }
  $stmt->close();

  $items = [];
  $subtotal = 0.0;
  $missing = [];

  foreach ($ids as $pid) {
    if (!isset($found[$pid])) {
      $missing[] = $pid;
      continue;
    }

    $qty = clamp_int((int)($cart[$pid] ?? 1), 1, 99);
    $name = (string)($found[$pid]['name'] ?? '');
    $price = (float)($found[$pid]['price'] ?? 0);
    if ($price < 0) $price = 0;

    $img = safe_image_src((string)($found[$pid]['image'] ?? ''));

    $line = $price * $qty;
    $subtotal += $line;

    $items[] = [
      'id' => (int)$pid,
      'name' => $name,
      'price' => $price,
      'image' => $img,
      'qty' => $qty,
      'line_total' => $line,
    ];
  }

  $shipping = 0.0;
  $grandTotal = $subtotal + $shipping;

  return [
    'items' => $items,
    'subtotal' => $subtotal,
    'shipping' => $shipping,
    'grandTotal' => $grandTotal,
    'missing' => $missing,
  ];
}

/* Load items (GET page view) */
$pack = load_checkout_items($con, $cart);

/* If some products missing: clean normal cart session */
if (!empty($pack['missing']) && !$isBuyNowCheckout) {
  foreach ($pack['missing'] as $mid) {
    unset($_SESSION['cart'][(int)$mid]);
  }
  $cart = (is_array($_SESSION['cart'] ?? null)) ? $_SESSION['cart'] : [];
  $norm2 = [];
  foreach ($cart as $k => $v) {
    $pid = (int)$k;
    if ($pid <= 0) continue;
    $norm2[$pid] = clamp_int((int)$v, 1, 99);
  }
  $_SESSION['cart'] = $norm2;

  $pack = load_checkout_items($con, $norm2);

  if (empty($pack['items'])) {
    header("Location: cart.php");
    exit;
  }
}

$items      = $pack['items'];
$subtotal   = (float)$pack['subtotal'];
$shipping   = (float)$pack['shipping'];
$grandTotal = (float)$pack['grandTotal'];

/* Buy now: if missing, go back to products */
if ($isBuyNowCheckout && empty($items)) {
  header("Location: index.php#products");
  exit;
}

/* =============================================================================
  Place Order Logic
============================================================================= */
$formError = '';
$fieldErrors = ['name' => '', 'phone' => '', 'address' => ''];

$fullName = '';
$phone = '';
$payment = 'COD';
$address = '';
$notes = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['place_order'])) {
  if (!csrf_validate((string)($_POST['csrf_token'] ?? ''))) {
    http_response_code(403);
    die("CSRF Token Validation Failed");
  }

  // Reload items at POST time too (prevents stale totals)
  $cartForPost = [];
  if ($isBuyNowCheckout && isset($_SESSION['buy_now']) && is_array($_SESSION['buy_now'])) {
    $pid = (int)($_SESSION['buy_now']['pid'] ?? 0);
    $qty = clamp_int((int)($_SESSION['buy_now']['qty'] ?? 1), 1, 99);
    if ($pid > 0) $cartForPost = [$pid => $qty];
  } else {
    $cartForPost = (is_array($_SESSION['cart'] ?? null)) ? $_SESSION['cart'] : [];
  }

  $normP = [];
  foreach ($cartForPost as $k => $v) {
    $pid = (int)$k;
    if ($pid <= 0) continue;
    $normP[$pid] = clamp_int((int)$v, 1, 99);
  }
  $cartForPost = $normP;

  $packPost = load_checkout_items($con, $cartForPost);
  $itemsPost = $packPost['items'];

  if (empty($itemsPost)) {
    header("Location: " . ($isBuyNowCheckout ? "index.php#products" : "cart.php"));
    exit;
  }

  $grandTotalPost = (float)$packPost['grandTotal'];

  // Read + validate fields
  $fullName = trim((string)($_POST['name'] ?? ''));
  $phone    = preg_replace('/\D+/', '', (string)($_POST['phone'] ?? ''));
  $payment  = (string)($_POST['payment_method'] ?? 'COD');
  $address  = trim((string)($_POST['address'] ?? ''));
  $notes    = trim((string)($_POST['notes'] ?? ''));

  // ✅ Payments: Khalti removed, Bank added
  $allowedPayments = ['COD', 'ESEWA', 'BANK', 'CARD'];
  if (!in_array($payment, $allowedPayments, true)) $payment = 'COD';

  $hasError = false;

  if ($fullName === '') {
    $fieldErrors['name'] = 'Recipient name is required.';
    $hasError = true;
  }

  if ($phone === '' || strlen($phone) !== 10) {
    $fieldErrors['phone'] = 'Please enter a valid 10-digit phone number (e.g. 98XXXXXXXX).';
    $hasError = true;
  }

  if ($address === '') {
    $fieldErrors['address'] = 'Delivery address is required.';
    $hasError = true;
  }

  if ($hasError) {
    $formError = "Please correct the highlighted fields and try again.";
  } else {
    if ($accountEmail === '' || !filter_var($accountEmail, FILTER_VALIDATE_EMAIL)) {
      $formError = "Email not found for this account. Please login again.";
    } else {
      try {
        $con->begin_transaction();

        $hasOrderNumber = column_exists($con, 'orders', 'order_number');
        $orderNumber = $hasOrderNumber ? ("ORD-" . date("Ymd") . "-" . strtoupper(bin2hex(random_bytes(3)))) : '';

        if ($hasOrderNumber) {
          $stmtOrder = $con->prepare("
            INSERT INTO orders
              (user_id, full_name, email, phone, address, notes, payment_method, total_amount, order_number)
            VALUES
              (?, ?, ?, ?, ?, ?, ?, ?, ?)
          ");
          $userId = (int)$_SESSION['user_id'];
          $email = $accountEmail;
          $totalAmount = (float)$grandTotalPost;

          $stmtOrder->bind_param(
            "issssssds",
            $userId,
            $fullName,
            $email,
            $phone,
            $address,
            $notes,
            $payment,
            $totalAmount,
            $orderNumber
          );
        } else {
          $stmtOrder = $con->prepare("
            INSERT INTO orders
              (user_id, full_name, email, phone, address, notes, payment_method, total_amount)
            VALUES
              (?, ?, ?, ?, ?, ?, ?, ?)
          ");
          $userId = (int)$_SESSION['user_id'];
          $email = $accountEmail;
          $totalAmount = (float)$grandTotalPost;

          $stmtOrder->bind_param(
            "issssssd",
            $userId,
            $fullName,
            $email,
            $phone,
            $address,
            $notes,
            $payment,
            $totalAmount
          );
        }

        $stmtOrder->execute();
        $orderId = (int)$con->insert_id;
        $stmtOrder->close();

        $stmtItem = $con->prepare("
          INSERT INTO order_items
            (order_id, product_id, product_name, unit_price, quantity, line_total)
          VALUES
            (?, ?, ?, ?, ?, ?)
        ");

        foreach ($itemsPost as $it) {
          $pid = (int)$it['id'];
          $productName = (string)$it['name'];
          $unitPrice = (float)$it['price'];
          $qty = (int)$it['qty'];
          $lineTotal = (float)$it['line_total'];

          $stmtItem->bind_param("iisdid", $orderId, $pid, $productName, $unitPrice, $qty, $lineTotal);
          $stmtItem->execute();
        }
        $stmtItem->close();

        $con->commit();

        if ($isBuyNowCheckout) unset($_SESSION['buy_now']);
        else unset($_SESSION['cart']);

        $_SESSION['last_order_id'] = $orderId;
        header("Location: confirm_purchase.php?order_id=" . urlencode((string)$orderId));
        exit;

      } catch (Throwable $e) {
        $con->rollback();
        $formError = "Order failed. Please try again.";
      }
    }
  }
}

$displayName = $fullName !== '' ? $fullName : ($accountName !== '' ? $accountName : '');
$NO_IMAGE = "assets/no-image.png";
$itemCount = 0;
foreach ($items as $it) { $itemCount += (int)$it['qty']; }

/* ✅ Same QR for eSewa and Bank */
$QR_IMAGE = "kumari_qr_with_logo.png";
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />

  <link rel="icon" href="rimpoche_logo.png" type="image/png">
  <link rel="apple-touch-icon" href="rimpoche_logo.png">
  <link rel="manifest" href="site.webmanifest">
  <meta name="theme-color" content="#0f172a">

  <title>Secure Checkout | Rimpoche Aruna Handicraft</title>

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

      --success:#059669;
      --danger:#b91c1c;

      --radius-lg:18px;
      --radius-md:14px;
      --radius-sm:12px;

      --shadow-soft: 0 8px 18px rgba(15,23,42,.05);
      --shadow: 0 18px 50px rgba(15,23,42,.08);

      --topbar-h:0px;
      --header-h:0px;
      --app-offset:0px;

      --trans: 220ms cubic-bezier(.2,.8,.2,1);
    }

    *{ box-sizing:border-box; }
    html{ scroll-behavior:smooth; }
    body{
      margin:0;
      font-family:'Inter', system-ui, -apple-system, Segoe UI, Arial, sans-serif;
      background:
        radial-gradient(1200px 500px at 20% -10%, rgba(212,175,55,.12), transparent 60%),
        radial-gradient(900px 450px at 90% 0%, rgba(15,23,42,.07), transparent 55%),
        var(--bg);
      color: var(--text);
      line-height: 1.55;
      padding-top: var(--app-offset);
      -webkit-font-smoothing: antialiased;
    }
    a{ text-decoration:none; color:inherit; }
    img{ max-width:100%; display:block; }

    .container{
      max-width:1200px;
      margin:0 auto;
      padding:0 20px;
    }

    /* Topbar */
    .topbar{
      position:fixed;
      top:0; left:0; right:0;
      z-index:1200;
      background: rgba(15,23,42,.92);
      color: rgba(255,255,255,.92);
      border-bottom: 1px solid rgba(255,255,255,.08);
      backdrop-filter: blur(10px);
    }
    .topbar-inner{
      display:flex;
      align-items:center;
      justify-content:space-between;
      gap:12px;
      padding:10px 0;
      flex-wrap:wrap;
      font-size:12px;
      font-weight: 900;
    }
    .pill{
      display:inline-flex;
      align-items:center;
      gap:8px;
      padding:7px 10px;
      border-radius:999px;
      background: rgba(255,255,255,.06);
      border: 1px solid rgba(255,255,255,.10);
    }
    .topbar a:hover{ color: var(--gold2); }

    /* Header */
    .header-main{
      position:fixed;
      top: var(--topbar-h);
      left:0; right:0;
      z-index:1100;
      background: rgba(255,255,255,.82);
      border-bottom: 1px solid rgba(231,229,228,.9);
      backdrop-filter: blur(12px);
      transition: box-shadow var(--trans);
    }
    .header-main.scrolled{ box-shadow: var(--shadow-soft); }

    .header-inner{
      display:flex;
      align-items:center;
      justify-content:space-between;
      gap:14px;
      padding:14px 0;
      flex-wrap:wrap;
    }
    .brand{
      display:flex;
      align-items:center;
      gap:12px;
      min-width: 240px;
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
      margin:0;
      font-family:"Playfair Display", serif;
      font-size:22px;
      letter-spacing:.3px;
      line-height:1.1;
    }
    .brand small{
      display:block;
      margin-top:3px;
      color: var(--muted);
      font-weight: 850;
      font-size:12px;
      text-transform: uppercase;
      letter-spacing:.08em;
    }

    .nav-links-top{
      display:flex;
      align-items:center;
      gap:10px;
      flex-wrap:wrap;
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
      flex-wrap:wrap;
    }

    .btn{
      display:inline-flex;
      align-items:center;
      justify-content:center;
      gap:8px;
      padding: 10px 12px;
      border-radius: 999px;
      font-weight: 950;
      font-size: 13px;
      border:1px solid transparent;
      background: transparent;
      transition: transform var(--trans), background var(--trans), border-color var(--trans), opacity var(--trans);
      user-select:none;
      cursor:pointer;
      white-space: nowrap;
    }
    .btn:active{ transform: translateY(0); }
    .btn-outline{
      background:#fff;
      border-color: var(--border);
      box-shadow: 0 1px 0 rgba(0,0,0,.02);
    }
    .btn-outline:hover{
      border-color:#d6d3d1;
      background: rgba(15,23,42,.02);
      transform: translateY(-1px);
    }

    .user-pill{
      display:inline-flex;
      align-items:center;
      gap:8px;
      padding:10px 12px;
      border-radius:999px;
      background:#fff;
      border:1px solid var(--border);
      font-weight: 950;
      font-size:13px;
      max-width: 220px;
      overflow:hidden;
      text-overflow:ellipsis;
      white-space:nowrap;
    }

    .cart-chip{ position:relative; }
    .cart-badge{
      position:absolute;
      top:-6px; right:-6px;
      background: var(--gold);
      color:#111;
      font-size:11px;
      font-weight: 950;
      padding:2px 7px;
      border-radius:999px;
      border: 2px solid #fff;
    }

    /* Layout */
    .wrapper{
      max-width: 1200px;
      margin: 26px auto 0;
      padding: 0 20px 70px;
      display:grid;
      grid-template-columns: 1fr 420px;
      gap: 22px;
    }
    @media (max-width: 992px){
      .wrapper{ grid-template-columns:1fr; }
      .sidebar{ order:-1; position: static !important; }
    }

    .card{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      box-shadow: var(--shadow);
      padding: 22px;
    }

    .card-head{
      display:flex;
      align-items:flex-start;
      justify-content:space-between;
      gap: 14px;
      margin-bottom: 14px;
      flex-wrap:wrap;
    }
    .title{
      margin:0;
      font-family:"Playfair Display", serif;
      font-size: 28px;
      letter-spacing:.2px;
      display:flex;
      align-items:center;
      gap:10px;
    }
    .subtitle{
      margin:8px 0 0;
      color: var(--muted);
      font-size: 13px;
      font-weight: 650;
      line-height: 1.6;
    }
    .tag{
      display:inline-flex;
      align-items:center;
      gap:8px;
      padding: 7px 10px;
      border-radius: 999px;
      border: 1px solid rgba(212,175,55,.35);
      background: rgba(212,175,55,.10);
      color: #6b4e13;
      font-size: 12px;
      font-weight: 950;
      white-space: nowrap;
    }

    .link-muted{
      text-decoration:none;
      color: var(--muted);
      font-weight: 900;
      font-size: 13px;
      padding: 9px 11px;
      border-radius: 12px;
      border: 1px solid transparent;
      white-space: nowrap;
      transition: background var(--trans), border-color var(--trans), transform var(--trans);
    }
    .link-muted:hover{
      color: var(--text);
      border-color: var(--border);
      background: rgba(15,23,42,.02);
      transform: translateY(-1px);
    }

    /* Stepper */
    .stepper{
      display:flex;
      gap:10px;
      margin: 0 0 14px 0;
      flex-wrap:wrap;
    }
    .step{
      flex:1;
      min-width: 180px;
      border: 1px solid var(--border);
      background: #fff;
      border-radius: 999px;
      padding: 10px 12px;
      font-size: 12px;
      font-weight: 950;
      color: var(--muted);
      display:flex;
      align-items:center;
      justify-content:center;
      gap:8px;
    }
    .step.active{
      color: var(--text);
      border-color: rgba(212,175,55,.50);
      box-shadow: 0 0 0 4px rgba(212,175,55,.14);
    }

    /* Alert */
    .alert{
      background: rgba(185,28,28,.06);
      border: 1px solid rgba(185,28,28,.22);
      color: #991b1b;
      padding: 12px 14px;
      border-radius: 14px;
      margin-bottom: 14px;
      font-weight: 900;
      font-size: 13px;
      display:flex;
      gap:10px;
      align-items:flex-start;
    }

    /* Form */
    .section-title{
      font-weight: 950;
      font-size: 13px;
      letter-spacing: .08em;
      text-transform: uppercase;
      color: #334155;
      margin: 18px 0 10px;
      display:flex;
      align-items:center;
      gap:10px;
    }
    .divider{
      height:1px;
      background: rgba(231,229,228,.9);
      margin: 14px 0;
    }

    .grid-2{
      display:grid;
      grid-template-columns: 1fr 1fr;
      gap: 14px;
    }
    @media (max-width: 620px){
      .grid-2{ grid-template-columns: 1fr; }
    }

    .form-group{ margin-bottom: 14px; }

    label{
      display:block;
      font-size: 12px;
      font-weight: 950;
      color: #475569;
      margin-bottom: 8px;
      text-transform: uppercase;
      letter-spacing: .7px;
    }

    input, select, textarea{
      width:100%;
      padding: 12px 14px;
      border: 1.6px solid var(--border);
      border-radius: 12px;
      font-family: inherit;
      font-size: 15px;
      font-weight: 650;
      background:#fff;
      transition: border-color var(--trans), box-shadow var(--trans);
    }
    textarea{ resize: vertical; min-height: 92px; }

    input:focus, select:focus, textarea:focus{
      outline:none;
      border-color: rgba(212,175,55,.95);
      box-shadow: 0 0 0 4px rgba(212,175,55,.14);
    }

    .help{
      color: var(--muted);
      font-size: 12px;
      margin-top: 6px;
      font-weight: 650;
      line-height: 1.5;
    }

    .field-error{
      margin-top: 8px;
      color: var(--danger);
      font-size: 12px;
      font-weight: 900;
    }
    .invalid input, .invalid textarea, .invalid select{
      border-color: rgba(185, 28, 28, .55);
      box-shadow: 0 0 0 4px rgba(185, 28, 28, .10);
    }

    /* Sidebar */
    .sidebar{ position: sticky; top: calc(var(--app-offset) + 14px); height: fit-content; }

    .summary-title{
      margin:0 0 12px;
      font-size: 16px;
      font-weight: 950;
      letter-spacing:.2px;
      display:flex;
      justify-content:space-between;
      align-items:center;
      gap:10px;
    }

    .mini-scroll{
      max-height: 320px;
      overflow-y:auto;
      margin-bottom: 12px;
      padding-right: 6px;
      scrollbar-width: thin;
      scrollbar-color: #d1d5db transparent;
    }
    .mini-scroll::-webkit-scrollbar{ width: 8px; }
    .mini-scroll::-webkit-scrollbar-thumb{ background:#d1d5db; border-radius:999px; }

    .product-mini{
      display:flex;
      gap: 12px;
      padding: 12px 0;
      border-bottom: 1px solid #f3f4f6;
    }
    .product-mini:last-child{ border-bottom:0; }
    .product-mini img{
      width: 62px;
      height: 62px;
      border-radius: 12px;
      object-fit: contain;
      background: #f3f4f6;
      border: 1px solid #f3f4f6;
      padding: 6px;
    }
    .truncate{
      white-space:nowrap;
      overflow:hidden;
      text-overflow:ellipsis;
    }

    .summary-row{
      display:flex;
      justify-content:space-between;
      align-items:center;
      margin: 10px 0;
      font-size: 14px;
      font-weight: 800;
    }
    .summary-total{
      margin-top: 12px;
      padding-top: 12px;
      border-top: 1px solid var(--border);
      font-weight: 950;
      font-size: 18px;
      display:flex;
      justify-content:space-between;
      align-items:center;
    }

    .btn-pay{
      width:100%;
      margin-top: 14px;
      background: linear-gradient(90deg, var(--gold), var(--gold2));
      color:#111827;
      border:none;
      padding: 16px 18px;
      border-radius: 14px;
      font-weight: 950;
      font-size: 14px;
      cursor:pointer;
      transition: transform var(--trans), filter var(--trans), opacity var(--trans);
      letter-spacing: .7px;
      display:inline-flex;
      align-items:center;
      justify-content:center;
      gap:10px;
    }
    .btn-pay:hover{ transform: translateY(-1px); filter: brightness(1.02); }
    .btn-pay:active{ transform: translateY(0); }
    .btn-pay[disabled]{ opacity:.70; cursor:not-allowed; transform:none; filter: none; }

    .trust{
      margin-top: 12px;
      display:flex;
      gap:10px;
      flex-wrap: wrap;
      color: var(--muted);
      font-size: 12px;
      font-weight: 900;
    }
    .trust .pill{
      border: 1px solid var(--border);
      background:#fff;
      color: var(--muted);
    }
    .secure-note{
      margin-top: 12px;
      color: var(--muted);
      font-size: 12px;
      font-weight: 650;
      line-height: 1.55;
    }

    /* Mobile summary (collapsible) */
    .summary-mobile{
      display:none;
      margin-bottom: 14px;
    }
    @media (max-width: 992px){
      .summary-mobile{ display:block; }
      .sidebar{ display:none; }
    }
    details.summary-details{
      background:#fff;
      border:1px solid var(--border);
      border-radius: 16px;
      box-shadow: var(--shadow-soft);
      overflow:hidden;
    }
    summary.summary-head{
      padding: 14px 16px;
      cursor:pointer;
      list-style:none;
      display:flex;
      align-items:center;
      justify-content:space-between;
      gap:12px;
      font-weight: 950;
    }
    summary.summary-head::-webkit-details-marker{ display:none; }
    .chev{ color: var(--muted); transition: transform var(--trans); }
    details[open] .chev{ transform: rotate(180deg); }

    /* Responsive header */
    @media (max-width: 980px){
      .nav-links-top{ display:none; }
    }

    @media (prefers-reduced-motion: reduce){
      *{ transition:none !important; animation:none !important; }
    }

    /* ===========================
       ✅ Professional QR Box
       ONLY QR + AMOUNT
       =========================== */
    .qr-box{
      display:none;
      margin-top: 12px;
      padding: 16px;
      border-radius: 18px;
      border: 1px solid rgba(212,175,55,.35);
      background:
        radial-gradient(700px 220px at 12% 0%, rgba(212,175,55,.18), transparent 55%),
        linear-gradient(180deg, rgba(255,255,255,.96), rgba(255,255,255,.85));
      box-shadow: 0 18px 40px rgba(15,23,42,.08);
      gap: 16px;
      align-items: center;
    }
    .qr-box.active{ display:flex; }

    @media (max-width: 720px){
      .qr-box{ flex-direction: column; align-items: stretch; }
    }

    .qr-img{
      width: 320px;
      height: 320px;
      border-radius: 18px;
      background: #fff;
      border: 1px solid rgba(231,229,228,.95);
      box-shadow: 0 18px 45px rgba(15,23,42,.12);
      object-fit: contain;
      padding: 16px;
      flex: 0 0 auto;
      margin: 0 auto;
    }
    @media (max-width: 720px){
      .qr-img{
        width: 100%;
        height: auto;
        aspect-ratio: 1 / 1;
        max-width: 520px;
      }
    }

    .amount-pill{
      display:inline-flex;
      align-items:center;
      justify-content:center;
      gap:10px;
      padding: 12px 14px;
      border-radius: 999px;
      background: #fff;
      border: 1px solid var(--border);
      font-size: 14px;
      font-weight: 950;
      color: var(--text);
      white-space: nowrap;
      box-shadow: 0 1px 0 rgba(0,0,0,.02);
      width: 100%;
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
      <a class="brand" href="index.php" aria-label="Go to homepage">
        <img src="rimpoche_logo.png" class="logo" alt="Handicraft Store" onerror="this.src='assets/no-image.png';">
        <div>
          <h1>Rimpoche Aruna Handicraft</h1>
          <small>Checkout</small>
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

        <span class="user-pill" title="Signed-in user">
          <i class="fa-solid fa-user"></i> <?= h($userDisplayName) ?>
        </span>

        <a class="btn btn-outline" href="logout.php"><i class="fa-solid fa-right-from-bracket"></i> Logout</a>
      </div>
    </div>
  </div>
</header>

<main class="wrapper">

  <!-- Mobile summary (collapsible) -->
  <div class="summary-mobile">
    <details class="summary-details" <?= $isBuyNowCheckout ? 'open' : '' ?>>
      <summary class="summary-head">
        <span>
          <i class="fa-solid fa-receipt"></i>
          Order Summary (<?= (int)$itemCount ?> item<?= $itemCount === 1 ? '' : 's' ?>)
        </span>
        <span>
          Rs. <?= number_format($grandTotal, 0) ?> <i class="fa-solid fa-chevron-down chev"></i>
        </span>
      </summary>

      <div style="padding: 14px 16px 16px;">
        <div class="mini-scroll">
          <?php foreach ($items as $item): ?>
            <div class="product-mini">
              <img
                src="<?= h((string)($item['image'] ?? '')) ?>"
                alt="<?= h((string)($item['name'] ?? 'Product')) ?>"
                onerror="this.onerror=null;this.src='<?= h($NO_IMAGE) ?>';"
              >
              <div style="flex:1; min-width:0;">
                <div class="truncate" style="font-weight:950; font-size:14px;"><?= h((string)$item['name']) ?></div>
                <div style="color:var(--muted); font-size:12px; font-weight:800;">
                  Qty: <?= (int)$item['qty'] ?> · Rs. <?= number_format((float)$item['price'], 0) ?> each
                </div>
              </div>
              <div style="font-weight:950; font-size:14px; white-space:nowrap;">
                Rs. <?= number_format((float)$item['line_total'], 0) ?>
              </div>
            </div>
          <?php endforeach; ?>
        </div>

        <div class="summary-row"><span>Subtotal</span><span>Rs. <?= number_format($subtotal, 0) ?></span></div>
        <div class="summary-row"><span>Shipping</span><span style="color:var(--success);font-weight:950;">Free</span></div>
        <div class="summary-total"><span>Total</span><span style="color:var(--brand);">Rs. <?= number_format($grandTotal, 0) ?></span></div>

        <button id="submitBtnMobile" type="submit" form="mainCheckout" class="btn-pay">
          COMPLETE ORDER <i class="fa-solid fa-arrow-right"></i>
        </button>

        <div class="trust" aria-label="Trust badges">
          <span class="pill"><i class="fa-solid fa-shield-halved"></i> Secure checkout</span>
          <span class="pill"><i class="fa-solid fa-truck-fast"></i> Fast dispatch</span>
          <span class="pill"><i class="fa-solid fa-rotate-left"></i> Support</span>
        </div>
      </div>
    </details>
  </div>

  <section>
    <div class="stepper" aria-label="Checkout steps">
      <div class="step"><i class="fa-solid fa-cart-shopping"></i> Cart</div>
      <div class="step active"><i class="fa-solid fa-lock"></i> Checkout</div>
      <div class="step"><i class="fa-solid fa-circle-check"></i> Confirm</div>
    </div>

    <div class="card">
      <div class="card-head">
        <div style="min-width: 280px;">
          <h2 class="title">
            <i class="fa-solid fa-lock" style="color:var(--gold)"></i>
            Secure Checkout
          </h2>

          <p class="subtitle">
            You are checking out as <strong><?= h($accountEmail !== '' ? $accountEmail : 'your account') ?></strong>.
            <?php if($isBuyNowCheckout): ?>
              &nbsp;<span class="tag"><i class="fa-solid fa-bolt"></i> Buy Now</span>
            <?php endif; ?>
          </p>
        </div>

        <a class="link-muted" href="<?= $isBuyNowCheckout ? 'index.php#products' : 'cart.php' ?>">
          <i class="fa-solid fa-arrow-left"></i> Back
        </a>
      </div>

      <?php if ($formError): ?>
        <div class="alert" role="alert" aria-live="polite">
          <i class="fa-solid fa-triangle-exclamation" style="margin-top:2px;"></i>
          <div><?= h($formError) ?></div>
        </div>
      <?php endif; ?>

      <form id="mainCheckout" method="POST" novalidate>
        <input type="hidden" name="csrf_token" value="<?= h($csrf) ?>">
        <input type="hidden" name="place_order" value="1">

        <div class="section-title"><i class="fa-solid fa-user"></i> Contact</div>

        <div class="grid-2">
          <div class="form-group <?= $fieldErrors['name'] ? 'invalid' : '' ?>">
            <label for="ship_name">Recipient Name</label>
            <input
              id="ship_name"
              type="text"
              name="name"
              placeholder="E.g. John Doe"
              value="<?= h($displayName) ?>"
              autocomplete="name"
              required
            >
            <?php if($fieldErrors['name']): ?>
              <div class="field-error"><?= h($fieldErrors['name']) ?></div>
            <?php endif; ?>
          </div>

          <div class="form-group <?= $fieldErrors['phone'] ? 'invalid' : '' ?>">
            <label for="ship_phone">Phone Number</label>
            <!-- ✅ Country code removed -->
            <input
              id="ship_phone"
              type="tel"
              name="phone"
              placeholder="98XXXXXXXX"
              value="<?= h($phone) ?>"
              required
              inputmode="numeric"
              autocomplete="tel"
              pattern="[0-9]{10}"
            >
            <div class="help">Enter a valid 10-digit number (digits only).</div>
            <?php if($fieldErrors['phone']): ?>
              <div class="field-error"><?= h($fieldErrors['phone']) ?></div>
            <?php endif; ?>
          </div>
        </div>

        <div class="divider"></div>

        <div class="section-title"><i class="fa-solid fa-location-dot"></i> Delivery</div>

        <div class="form-group <?= $fieldErrors['address'] ? 'invalid' : '' ?>">
          <label for="ship_address">Full Delivery Address</label>
          <textarea
            id="ship_address"
            name="address"
            rows="3"
            placeholder="House no, Street, Ward, City..."
            autocomplete="street-address"
            required
          ><?= h($address) ?></textarea>
          <?php if($fieldErrors['address']): ?>
            <div class="field-error"><?= h($fieldErrors['address']) ?></div>
          <?php endif; ?>
          <div class="help">
            Tip: include landmarks (e.g. “Near Nagbahal”) to speed up delivery.
          </div>
        </div>

        <div class="divider"></div>

        <div class="section-title"><i class="fa-solid fa-credit-card"></i> Payment</div>

        <div class="grid-2">
          <div class="form-group">
            <label for="pay_method">Payment Method</label>
            <select id="pay_method" name="payment_method" required>
              <option value="COD"   <?= $payment === 'COD' ? 'selected' : '' ?>>Cash on Delivery</option>
              <option value="ESEWA" <?= $payment === 'ESEWA' ? 'selected' : '' ?>>eSewa (QR)</option>
              <option value="BANK"  <?= $payment === 'BANK' ? 'selected' : '' ?>>Bank (QR)</option>
              <option value="CARD"  <?= $payment === 'CARD' ? 'selected' : '' ?>>Credit / Debit Card</option>
            </select>

            <!-- ✅ Payment UI: ONLY QR + AMOUNT (no description, no transaction input) -->
            <div id="walletBox" class="qr-box" aria-live="polite">
              <img
                src="<?= h($QR_IMAGE) ?>"
                class="qr-img"
                alt="Scan QR to pay"
                onerror="this.onerror=null;this.src='<?= h($NO_IMAGE) ?>';"
              >
              <div class="amount-pill">
                <i class="fa-solid fa-receipt"></i>
                Total: Rs. <?= number_format($grandTotal, 0) ?>
              </div>
            </div>
          </div>

          <div class="form-group">
            <label>Account Email</label>
            <input type="text" value="<?= h($accountEmail !== '' ? $accountEmail : '-') ?>" readonly>
            <div class="help">This email will be attached to your order.</div>
          </div>
        </div>

        <div class="section-title"><i class="fa-solid fa-note-sticky"></i> Notes</div>

        <div class="form-group">
          <label for="order_notes">Order Notes (Optional)</label>
          <textarea
            id="order_notes"
            name="notes"
            rows="2"
            placeholder="Instructions for the rider..."
          ><?= h($notes) ?></textarea>
          <div class="help">Example: “Call before arriving” or “Leave at reception”.</div>
        </div>

        <!-- Desktop submit button (kept for fallback) -->
        <button id="submitBtn" type="submit" class="btn-pay" style="display:none;">
          COMPLETE ORDER <i class="fa-solid fa-arrow-right"></i>
        </button>
      </form>
    </div>
  </section>

  <!-- Desktop sidebar summary -->
  <aside class="sidebar">
    <div class="card">
      <div class="summary-title">
        <span><i class="fa-solid fa-receipt"></i> Order Summary</span>
        <span style="color:var(--muted); font-size:12px; font-weight:950;">
          <?= (int)$itemCount ?> item<?= $itemCount === 1 ? '' : 's' ?>
        </span>
      </div>

      <div class="mini-scroll" aria-label="Products in order">
        <?php foreach ($items as $item): ?>
          <div class="product-mini">
            <img
              src="<?= h((string)($item['image'] ?? '')) ?>"
              alt="<?= h((string)($item['name'] ?? 'Product')) ?>"
              onerror="this.onerror=null;this.src='<?= h($NO_IMAGE) ?>';"
            >
            <div style="flex:1; min-width:0;">
              <div class="truncate" style="font-weight:950; font-size:14px;">
                <?= h((string)$item['name']) ?>
              </div>
              <div style="color:var(--muted); font-size:12px; font-weight:800;">
                Qty: <?= (int)$item['qty'] ?> · Rs. <?= number_format((float)$item['price'], 0) ?> each
              </div>
            </div>
            <div style="font-weight:950; font-size:14px; white-space:nowrap;">
              Rs. <?= number_format((float)$item['line_total'], 0) ?>
            </div>
          </div>
        <?php endforeach; ?>
      </div>

      <div class="summary-row">
        <span>Subtotal</span>
        <span>Rs. <?= number_format($subtotal, 0) ?></span>
      </div>
      <div class="summary-row">
        <span>Shipping</span>
        <span style="color:var(--success); font-weight:950;">Free</span>
      </div>
      <div class="summary-total">
        <span>Total</span>
        <span style="color:var(--brand);">Rs. <?= number_format($grandTotal, 0) ?></span>
      </div>

      <button id="submitBtnDesktop" type="submit" form="mainCheckout" class="btn-pay">
        COMPLETE ORDER <i class="fa-solid fa-arrow-right"></i>
      </button>

      <div class="trust" aria-label="Trust badges">
        <span class="pill"><i class="fa-solid fa-shield-halved"></i> Secure checkout</span>
        <span class="pill"><i class="fa-solid fa-truck-fast"></i> Fast dispatch</span>
        <span class="pill"><i class="fa-solid fa-rotate-left"></i> Easy support</span>
      </div>

      <div class="secure-note">
        By placing your order, you confirm that your delivery details are accurate.
        We’ll contact you using the phone number provided if needed.
      </div>
    </div>
  </aside>
</main>

<script>
/* Layout offsets so fixed topbar/header never overlaps content */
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
updateOffsets();
updateHeaderShadow();
window.addEventListener('resize', updateOffsets, { passive:true });
window.addEventListener('scroll', updateHeaderShadow, { passive:true });
if (document.fonts && document.fonts.ready) {
  document.fonts.ready.then(updateOffsets).catch(()=>{});
}

/* ✅ QR toggling: show QR for ESEWA and BANK (same QR image), hide otherwise */
const paySelect = document.getElementById('pay_method');
const walletBox = document.getElementById('walletBox');

function updateWalletBox(){
  const v = (paySelect?.value || 'COD');
  const show = (v === 'ESEWA' || v === 'BANK');
  walletBox?.classList.toggle('active', show);
}
paySelect?.addEventListener('change', updateWalletBox);
updateWalletBox();

/* Phone input: digits only + limit 10 */
const phoneInput = document.getElementById('ship_phone');
phoneInput?.addEventListener('input', ()=>{
  let v = phoneInput.value || '';
  v = v.replace(/\D/g,'').slice(0,10);
  phoneInput.value = v;
});

/* Submit UX: sanitize phone + disable both buttons + spinner */
(function(){
  const form = document.getElementById('mainCheckout');
  const btnDesktop  = document.getElementById('submitBtnDesktop');
  const btnMobile   = document.getElementById('submitBtnMobile');

  function setBusy(){
    [btnDesktop, btnMobile].forEach(btn=>{
      if(!btn) return;
      btn.disabled = true;
      btn.innerHTML = 'PROCESSING... <i class="fa-solid fa-circle-notch fa-spin"></i>';
    });
  }
  function setNotBusy(){
    [btnDesktop, btnMobile].forEach(btn=>{
      if(!btn) return;
      btn.disabled = false;
      btn.innerHTML = 'COMPLETE ORDER <i class="fa-solid fa-arrow-right"></i>';
    });
  }

  form?.addEventListener('submit', function(e){
    if (phoneInput){
      phoneInput.value = (phoneInput.value || '').replace(/\D/g,'').slice(0,10);
      if (phoneInput.value.length !== 10){
        e.preventDefault();
        phoneInput.focus();
        phoneInput.scrollIntoView({behavior:'smooth', block:'center'});
        return;
      }
    }

    const name = document.getElementById('ship_name');
    const addr = document.getElementById('ship_address');
    if (name && (name.value || '').trim() === ''){
      e.preventDefault();
      name.focus();
      return;
    }
    if (addr && (addr.value || '').trim() === ''){
      e.preventDefault();
      addr.focus();
      return;
    }

    setBusy();
    setTimeout(()=>{ try{ setNotBusy(); }catch(_){} }, 12000);
  });
})();
</script>

</body>
</html>

