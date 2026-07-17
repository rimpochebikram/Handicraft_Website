<?php
declare(strict_types=1);

/* ===========================
   Security headers (safe defaults)
=========================== */
header('X-Frame-Options: SAMEORIGIN');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: strict-origin-when-cross-origin');
header('Permissions-Policy: geolocation=(), microphone=(), camera=()');

/* ===========================
   Safer session cookies (must be before session_start)
=========================== */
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

/* ===========================
   Session Hardening
=========================== */
if (!isset($_SESSION['__init'])) {
  $_SESSION['__init'] = true;
  session_regenerate_id(true);
}

/* ===========================
   Auth Guard (keep redirects unchanged)
=========================== */
if (!isset($_SESSION['user_id'])) {
  $_SESSION['redirect_after_login'] = 'cart.php';
  header("Location: Userlogin.php?mode=login&redirect=" . urlencode('cart.php'));
  exit;
}

/* ===========================
   Helpers
=========================== */
function h($v): string {
  return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
}

function column_exists(mysqli $con, string $table, string $column): bool {
  $table  = $con->real_escape_string($table);
  $column = $con->real_escape_string($column);
  $res = $con->query("SHOW COLUMNS FROM `$table` LIKE '$column'");
  return $res && $res->num_rows > 0;
}

/* ===========================
   CSRF
=========================== */
function csrf_token(): string {
  if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
  }
  return (string)$_SESSION['csrf_token'];
}
$csrf = csrf_token();

/* ===========================
   Image Security
=========================== */
function safe_image_src(?string $src): string {
  $src = trim((string)$src);
  if ($src === '' || preg_match('~^\s*(javascript:|data:)~i', $src)) return 'assets/no-image.png';
  if (strpos($src, '..') !== false) return 'assets/no-image.png';
  $isHttp = (bool)preg_match('~^https?://~i', $src);
  $isRelative = (bool)preg_match('~^[a-zA-Z0-9_\-./]+$~', $src);
  return ($isHttp || $isRelative) ? $src : 'assets/no-image.png';
}

/* ===========================
   Initialize + Normalize Cart (bug fixes)
=========================== */
if (!isset($_SESSION['cart']) || !is_array($_SESSION['cart'])) {
  $_SESSION['cart'] = [];
}

$normalized = [];
foreach ($_SESSION['cart'] as $k => $v) {
  $pid = (int)$k;
  if ($pid <= 0) continue;

  $q = (int)$v;
  if ($q < 1) $q = 1;
  if ($q > 99) $q = 99;

  $normalized[$pid] = $q;
}
$_SESSION['cart'] = $normalized;

/* ===========================
   Load Products for Cart
   Bug fixes:
   - filter is_active=1 if column exists
   - drop missing/inactive products from session cart
=========================== */
$cart = $_SESSION['cart'];
$items = [];
$grandTotal = 0.0;

$productsHasIsActive = column_exists($con, 'products', 'is_active');

if (!empty($cart)) {
  $ids = array_keys($cart);
  $placeholders = implode(',', array_fill(0, count($ids), '?'));

  $sql = "SELECT id, name, price, image FROM products WHERE id IN ($placeholders)";
  if ($productsHasIsActive) $sql .= " AND is_active=1";

  $stmt = $con->prepare($sql);
  $stmt->bind_param(str_repeat('i', count($ids)), ...$ids);
  $stmt->execute();
  $result = $stmt->get_result();

  $found = [];
  while ($row = $result->fetch_assoc()) {
    $found[(int)$row['id']] = $row;
  }
  $stmt->close();

  foreach ($ids as $pid) {
    if (!isset($found[$pid])) {
      unset($_SESSION['cart'][$pid]);
      continue;
    }

    $qty = (int)($_SESSION['cart'][$pid] ?? 0);
    if ($qty < 1) {
      unset($_SESSION['cart'][$pid]);
      continue;
    }
    if ($qty > 99) $qty = 99;
    $_SESSION['cart'][$pid] = $qty;

    $row = $found[$pid];
    $price = (float)($row['price'] ?? 0);
    if ($price < 0) $price = 0;

    $sub = $price * $qty;
    $grandTotal += $sub;

    $items[] = [
      'id' => (int)$row['id'],
      'name' => (string)($row['name'] ?? ''),
      'price' => $price,
      'image' => (string)($row['image'] ?? ''),
      'qty' => $qty,
      'sub_total' => $sub,
    ];
  }
}

/* Shipping (keep consistent: Free) */
$shipping = 0.0;
$payable  = max(0.0, $grandTotal + $shipping);

$cartCount = !empty($_SESSION['cart']) ? (int)array_sum(array_map('intval', $_SESSION['cart'])) : 0;

/* User display name (more robust) */
$userName = (string)(
  $_SESSION['user_name']
  ?? $_SESSION['full_name']
  ?? $_SESSION['username']
  ?? $_SESSION['email']
  ?? 'User'
);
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
<title>Your Cart | Handicraft Store</title>
<meta name="theme-color" content="#0f172a">

<link rel="icon" href="rimpoche_logo.png" sizes="any">
<link rel="apple-touch-icon" sizes="180x180" href="rimpoche_logo.png">

<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Playfair+Display:wght@700;800&family=Inter:wght@300;400;500;600;700;800;900&display=swap" rel="stylesheet">
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">

<style>
:root{
  --bg:#f7f6f3;
  --card:#ffffff;
  --text:#0f172a;
  --muted:#64748b;
  --border:#e2e8f0;

  --accent:#0f172a;
  --gold:#d4af37;
  --gold2:#f0c94a;

  --radius-lg:20px;
  --radius-md:14px;
  --radius-sm:12px;

  --container:1200px;

  /* computed by JS */
  --topbar-h:0px;
  --header-h:0px;
  --app-offset:0px;

  --shadow-sm: 0 10px 24px rgba(15,23,42,.08);
  --shadow-md: 0 18px 50px rgba(15,23,42,.10);

  --trans: 220ms cubic-bezier(.2,.8,.2,1);
}

*{box-sizing:border-box}
html,body{height:100%}
body{
  margin:0;
  font-family:'Inter',system-ui,-apple-system,Segoe UI,Arial,sans-serif;
  background:
    radial-gradient(900px 450px at 20% 5%, rgba(212,175,55,.12), transparent 60%),
    radial-gradient(900px 550px at 85% 15%, rgba(15,23,42,.08), transparent 60%),
    var(--bg);
  color:var(--text);
  padding-top: var(--app-offset);
  -webkit-font-smoothing: antialiased;
}
a{text-decoration:none;color:inherit}
.container{width:min(var(--container), calc(100% - 40px)); margin:0 auto;}

.sr-only{
  position:absolute;
  width:1px;height:1px;
  padding:0;margin:-1px;
  overflow:hidden;clip:rect(0,0,0,0);
  white-space:nowrap;border:0;
}

/* Topbar */
.topbar{
  position:fixed; top:0; left:0; width:100%;
  z-index:10000;
  background:rgba(15,23,42,.92);
  color:#e5e7eb;
  border-bottom:1px solid rgba(255,255,255,.08);
  backdrop-filter: blur(10px);
}
.topbar-inner{
  display:flex;
  align-items:center;
  justify-content:space-between;
  gap:12px;
  padding:10px 0;
  font-size:12px;
  font-weight:900;
  flex-wrap:wrap;
}
.pill{
  display:inline-flex;
  align-items:center;
  gap:8px;
  padding:7px 10px;
  border-radius:999px;
  background:rgba(255,255,255,.06);
  border:1px solid rgba(255,255,255,.10);
}
.topbar a{color:#e5e7eb}
.topbar a:hover{color: var(--gold2)}

/* Header */
.header-main{
  position:fixed;
  top:var(--topbar-h);
  left:0;
  width:100%;
  z-index:9999;
  background: rgba(255,255,255,.82);
  backdrop-filter: blur(12px);
  border-bottom:1px solid rgba(226,232,240,.95);
  transition: box-shadow var(--trans);
}
.header-main.scrolled{ box-shadow: var(--shadow-sm); }

.header-inner{
  display:flex;
  align-items:center;
  justify-content:space-between;
  gap:14px;
  padding: 14px 0;
}
.brand{
  display:flex;
  align-items:center;
  gap:12px;
  min-width: 220px;
}
.logo{
  width:42px;height:42px;
  object-fit:contain;
  border-radius: 12px;
  background: #fff;
  border: 1px solid rgba(226,232,240,.95);
  padding: 6px;
}
.brand h1{
  margin:0;
  font-family:'Playfair Display',serif;
  font-size:22px;
  letter-spacing:.2px;
  line-height:1.1;
}
.brand small{
  display:block;
  margin-top:2px;
  color:var(--muted);
  font-weight:800;
  font-size:12px;
  letter-spacing:.08em;
  text-transform: uppercase;
}

.nav-links-top{
  display:flex;
  gap:10px;
  align-items:center;
  flex-wrap:wrap;
}
.nav-links-top a{
  font-weight:900;
  font-size:14px;
  color: #111827;
  padding:10px 12px;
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

/* Buttons */
.btn{
  display:inline-flex;
  align-items:center;
  justify-content:center;
  gap:10px;
  height:42px;
  padding:0 14px;
  border-radius:999px;
  font-weight:900;
  font-size:13px;
  letter-spacing:.45px;
  border:1px solid transparent;
  cursor:pointer;
  white-space:nowrap;
  transition: transform var(--trans), background var(--trans), box-shadow var(--trans), border-color var(--trans), opacity var(--trans);
  user-select:none;
}
.btn:active{ transform: translateY(0); }
.btn-outline{
  background: #fff;
  border-color: rgba(15,23,42,.14);
  color:var(--accent);
  box-shadow: 0 1px 0 rgba(15,23,42,.02);
}
.btn-outline:hover{background: rgba(15,23,42,.03); transform: translateY(-1px);}

.btn-danger{
  background:#fff;
  border-color: rgba(239,68,68,.35);
  color:#b91c1c;
}
.btn-danger:hover{ background:#fff1f2; transform: translateY(-1px); }

.icon-badge-wrap{ position:relative; }
.cart-badge{
  position:absolute;
  top:-7px;
  right:-7px;
  background: var(--gold);
  color:#000;
  font-size:11px;
  font-weight:900;
  padding:3px 8px;
  border-radius:999px;
  border:2px solid #fff;
  display:inline-flex;
  align-items:center;
  justify-content:center;
  min-width: 22px;
}

.user-pill{
  display:inline-flex;
  align-items:center;
  gap:10px;
  height:42px;
  padding:0 14px;
  border-radius:999px;
  border:1px solid rgba(226,232,240,.95);
  background:#fff;
  color:var(--accent);
  font-size:13px;
  font-weight:900;
}

/* Page spacing */
main{ padding: 26px 0 46px; }

/* Cart layout */
.cart-grid{
  display:grid;
  grid-template-columns: 1fr 400px;
  gap:22px;
}
@media (max-width: 1024px){ .cart-grid{grid-template-columns:1fr} }

/* Cards */
.card{
  background:var(--card);
  border:1px solid var(--border);
  border-radius:var(--radius-lg);
  box-shadow:var(--shadow-md);
  overflow:hidden;
}
.items-header{
  padding:22px;
  border-bottom:1px solid var(--border);
  display:flex;
  justify-content:space-between;
  align-items:flex-end;
  gap:14px;
}
.items-header h2{
  margin:0;
  font-family:'Playfair Display',serif;
  font-size:1.9rem;
  line-height:1.1;
}
.items-header p{margin:8px 0 0;color:var(--muted);font-size:.95rem;font-weight:650;}
.header-actions{ display:flex; align-items:center; gap:10px; flex-wrap:wrap; justify-content: flex-end;  }

/* Cart list (professional, responsive) */
.cart-list{ display:flex; flex-direction:column; }
.cart-item{
  display:grid;
  grid-template-columns: 1.2fr .8fr .5fr auto;
  gap: 14px;
  padding:18px 22px;
  border-bottom:1px solid var(--border);
  align-items:center;
}
.cart-item:last-child{ border-bottom:none; }

.item-product{
  display:flex;
  align-items:center;
  gap:14px;
  min-width: 260px;
}
.item-product img{
  width:82px;height:82px;
  object-fit:contain;
  border-radius:var(--radius-md);
  background:#f1f5f9;
  border:1px solid #edf2f7;
  padding:8px;
}
.item-title{ font-weight:950; font-size:1.02rem; margin:0 0 2px; }
.item-meta{ color:var(--muted); font-weight:700; font-size:.88rem; }
.item-price{
  margin-top:6px;
  font-weight:950;
  color:#111827;
  font-size:.95rem;
}

.qty-pill{
  display:inline-flex;
  align-items:center;
  background:#f1f5f9;
  padding:6px;
  border-radius:999px;
  gap:8px;
  width: fit-content;
}
.qty-btn{
  width:36px;height:36px;
  border-radius:999px;
  border:1px solid #e5e7eb;
  background:#fff;
  cursor:pointer;
  transition: background var(--trans), transform var(--trans), border-color var(--trans);
  display:flex;
  align-items:center;
  justify-content:center;
}
.qty-btn:hover{ background:var(--accent); color:#fff; border-color:var(--accent); transform: translateY(-1px); }
.qty-btn:active{ transform: translateY(0); }
.qty-btn:disabled{ opacity:.55; cursor:not-allowed; transform:none; background:#fff; color:#94a3b8; border-color:#e5e7eb; }

.qty-val{
  width:44px;
  text-align:center;
  border:none;
  background:transparent;
  font-weight:950;
  color:var(--accent);
  outline:none;
}

.item-subtotal{
  font-weight:950;
  font-size:1.02rem;
  color:#0f172a;
}

.remove-btn{
  border:none;
  background:transparent;
  cursor:pointer;
  color:#94a3b8;
  transition: background var(--trans), color var(--trans), transform var(--trans);
  padding:10px;
  border-radius:12px;
}
.remove-btn:hover{ color:#ef4444; background:#fff1f2; transform: translateY(-1px); }
.remove-btn:active{ transform: translateY(0); }

/* Summary */
.summary-side{
  position:sticky;
  top: calc(var(--app-offset) + 18px);
  height:fit-content;
}
@media (max-width:1024px){ .summary-side{ position:static; } }

.summary-card{
  padding:26px;
  border-radius:var(--radius-lg);
  background:linear-gradient(180deg, #0f172a, #111827);
  color:#fff;
  border:1px solid rgba(255,255,255,.08);
  box-shadow:0 16px 50px rgba(15, 23, 42, .25);
}
.summary-title{
  font-family:'Playfair Display',serif;
  font-size:1.55rem;
  margin:0 0 16px;
}
.summary-line{
  display:flex;
  justify-content:space-between;
  margin:12px 0;
  color:#94a3b8;
  font-weight:900;
}
.summary-line strong{color:#fff}
.summary-total{
  margin-top:18px;
  padding-top:18px;
  border-top:1px solid rgba(148,163,184,.25);
  display:flex;
  justify-content:space-between;
  font-size:1.18rem;
  font-weight:950;
  color:#fff;
}
.btn-checkout{
  width:100%;
  background: linear-gradient(90deg, var(--gold), var(--gold2));
  color:#111827;
  border:none;
  padding:16px 18px;
  border-radius:var(--radius-md);
  font-weight:950;
  font-size:1rem;
  cursor:pointer;
  margin-top:16px;
  transition: transform var(--trans), filter var(--trans), opacity var(--trans);
  display:inline-flex;
  justify-content:center;
  align-items:center;
  gap:10px;
}
.btn-checkout:hover{ transform: translateY(-2px); filter: brightness(1.02); }
.btn-checkout:active{ transform: translateY(0); }
.btn-checkout.disabled{opacity:.58; pointer-events:none; filter: grayscale(1);}

.trust{
  margin-top: 16px;
  display:grid;
  gap:10px;
  color:#94a3b8;
  font-weight:800;
  font-size:.88rem;
}
.trust .row{
  display:flex;
  align-items:center;
  justify-content:space-between;
}
.trust i{ color: rgba(240,201,74,.95); }

/* Empty state */
.empty-state{
  text-align:center;
  padding: 54px 18px 44px;
}
.empty-state i{font-size:3rem;color:#cbd5e1;margin-bottom:14px;}
.empty-state h3{margin:8px 0 6px; font-size:1.35rem;}
.empty-state p{margin:0;color:var(--muted);font-weight:650}
.empty-state .btn-checkout{
  width:auto;margin-top:18px;padding:12px 22px;
}

/* Small screens */
@media (max-width: 880px){
  .cart-item{
    grid-template-columns: 1fr;
    gap: 12px;
    align-items:stretch;
  }
  .item-product{ min-width: 0; }
  .item-actions{
    display:flex;
    align-items:center;
    justify-content:space-between;
    gap: 10px;
    flex-wrap:wrap;
  }
  .item-subtotal{ font-size: 1.05rem; }
}
@media (max-width: 760px){
  .nav-links-top{display:none;}
  .brand h1{ font-size: 20px; }
  .container{ width: min(var(--container), calc(100% - 28px)); }
}

/* Toast */
.toast{
  position: fixed;
  left: 50%;
  bottom: 22px;
  transform: translateX(-50%) translateY(12px);
  background: rgba(15,23,42,.96);
  color:#fff;
  border: 1px solid rgba(255,255,255,.10);
  box-shadow: 0 18px 50px rgba(0,0,0,.18);
  border-radius: 999px;
  padding: 12px 16px;
  display:flex;
  align-items:center;
  gap:10px;
  opacity: 0;
  pointer-events: none;
  transition: opacity var(--trans), transform var(--trans);
  z-index: 20000;
  font-weight: 850;
}
.toast.show{
  opacity: 1;
  pointer-events: auto;
  transform: translateX(-50%) translateY(0);
}
.toast i{ color: #4ade80; }

/* Reduced motion */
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

<!-- Header -->
<header class="header-main" id="siteHeader">
  <div class="container">
    <div class="header-inner">
      <a class="brand" href="index.php" aria-label="Go to homepage">
        <img src="rimpoche_logo.png" class="logo" alt="Handicraft Store" onerror="this.src='assets/no-image.png';">
        <div>
          <h1>Rimpoche Aruna Handicraft</h1>
          <small>Cart</small>
        </div>
      </a>

      <nav class="nav-links-top" aria-label="Primary">
        <a href="index.php#products">Shop</a>
        <a href="my_orders.php">My Orders</a>
        <a href="index.php#visit">Visit</a>
        <a href="index.php#contact">Contact</a>
      </nav>

      <div class="nav-actions-top">
        <a class="btn btn-outline icon-badge-wrap" href="cart.php" aria-label="Cart">
          <i class="fa-solid fa-bag-shopping"></i> Cart
          <span id="cartBadge" class="cart-badge" style="display:<?= $cartCount > 0 ? 'inline-flex' : 'none' ?>;">
            <?= (int)$cartCount ?>
          </span>
        </a>

        <span class="user-pill" title="Signed in user">
          <i class="fa-solid fa-user"></i>
          <span style="max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;"><?= h($userName) ?></span>
        </span>

        <a class="btn btn-outline" href="logout.php"><i class="fa-solid fa-right-from-bracket"></i> Logout</a>
      </div>
    </div>
  </div>
</header>

<main class="container">
  <div class="cart-grid">

    <!-- LEFT -->
    <section class="card" aria-label="Cart items">
      <div class="items-header">
        <div>
          <h2>Your Bag</h2>
          <p>Review your selections and update quantity before checkout.</p>
        </div>

        <div class="header-actions">
          <a class="btn btn-outline" href="index.php#products">
            <i class="fa-solid fa-arrow-left"></i> Continue Shopping
          </a>

          <button
            type="button"
            onclick="cartAction('clear')"
            id="btnClearCart"
            class="btn btn-danger"
            <?= empty($items) ? 'disabled' : '' ?>
          >
            <i class="fa-solid fa-trash-can"></i> Clear
          </button>
        </div>
      </div>

      <div id="emptyBox" class="empty-state" style="display:<?= empty($items) ? 'block' : 'none' ?>;">
        <i class="fa-solid fa-bag-shopping"></i>
        <h3>Your bag is empty</h3>
        <p>Discover unique handmade treasures in our shop.</p>
        <a href="index.php#products" class="btn-checkout">Go Shopping</a>
      </div>

      <div id="listWrap" style="display:<?= empty($items) ? 'none' : 'block' ?>;">
        <div class="cart-list" id="cartList">
          <?php foreach ($items as $p): $pid = (int)$p['id']; ?>
            <div class="cart-item" id="row-<?= $pid ?>">
              <div class="item-product">
                <img src="<?= h(safe_image_src($p['image'] ?? null)) ?>" alt="<?= h((string)$p['name']) ?>" onerror="this.src='assets/no-image.png';">
                <div>
                  <div class="item-title"><?= h((string)$p['name']) ?></div>
                  <div class="item-meta">Authentic Handmade • Premium Craft</div>
                  <div class="item-price">Rs. <?= number_format((float)$p['price'], 0) ?> <span style="color:var(--muted);font-weight:800;">/ item</span></div>
                </div>
              </div>

              <div class="item-actions">
                <div class="qty-pill" aria-label="Quantity controls">
                  <button type="button" class="qty-btn" onclick="cartAction('dec', <?= $pid ?>)" aria-label="Decrease quantity">
                    <i class="fa-solid fa-minus"></i>
                  </button>

                  <input type="text" class="qty-val" id="qty-<?= $pid ?>" value="<?= (int)$p['qty'] ?>" readonly aria-label="Quantity">

                  <button type="button" class="qty-btn" onclick="cartAction('inc', <?= $pid ?>)" aria-label="Increase quantity">
                    <i class="fa-solid fa-plus"></i>
                  </button>
                </div>
              </div>

              <div class="item-subtotal">
                Rs. <span id="sub-<?= $pid ?>"><?= number_format((float)$p['sub_total'], 0) ?></span>
              </div>

              <div style="text-align:right;">
                <button type="button" class="remove-btn" onclick="cartAction('remove', <?= $pid ?>)" title="Remove item" aria-label="Remove item">
                  <i class="fa-solid fa-xmark"></i>
                </button>
              </div>
            </div>
          <?php endforeach; ?>
        </div>
      </div>
    </section>

    <!-- RIGHT -->
    <aside class="summary-side" aria-label="Order summary">
      <div class="summary-card">
        <h3 class="summary-title">Summary</h3>

        <div class="summary-line">
          <span>Subtotal</span>
          <strong>Rs. <span id="sumSubtotal"><?= number_format((float)$grandTotal, 0) ?></span></strong>
        </div>

        <div class="summary-line">
          <span>Shipping</span>
          <strong><span id="sumShipping"><?= $shipping > 0 ? 'Rs. ' . number_format($shipping, 0) : 'Free' ?></span></strong>
        </div>

        <div class="summary-total">
          <span>Total</span>
          <span>Rs. <span id="sumPayable"><?= number_format((float)$payable, 0) ?></span></span>
        </div>

        <!-- If cart empty, block navigation -->
        <a href="<?= empty($items) ? 'javascript:void(0)' : 'checkout.php' ?>"
           id="checkoutBtn"
           class="btn-checkout <?= empty($items) ? 'disabled' : '' ?>"
           <?= empty($items) ? 'aria-disabled="true"' : '' ?>>
          Secure Checkout <i class="fa-solid fa-arrow-right"></i>
        </a>

        <div class="trust" aria-label="Trust badges">
          <div class="row"><span><i class="fa-solid fa-shield-halved"></i> Secure checkout</span><span>Protected</span></div>
          <div class="row"><span><i class="fa-solid fa-truck-fast"></i> Fast dispatch</span><span>24–48h</span></div>
          <div class="row"><span><i class="fa-solid fa-rotate-left"></i> Easy support</span><span>Help anytime</span></div>
        </div>
      </div>
    </aside>

  </div>
</main>

<!-- Toast -->
<div class="toast" id="toast" role="status" aria-live="polite">
  <i class="fa-solid fa-circle-check"></i>
  <span id="toastText">Updated</span>
</div>

<script>
const CSRF_TOKEN = <?= json_encode($csrf) ?>;

/* Dynamic offsets to avoid overlap (bug fix / professional) */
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
  header.classList.toggle('scrolled', window.scrollY > 8);
}

/* Toast */
let toastTimer = null;
function showToast(msg){
  const el = document.getElementById('toast');
  const txt = document.getElementById('toastText');
  if(!el || !txt) return;
  txt.textContent = msg || 'Done';
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(()=> el.classList.remove('show'), 1700);
}

/* Number format */
function nf(n){
  n = Math.round(Number(n || 0));
  return n.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

/* Badge update */
function setCartBadge(count){
  const badge = document.getElementById('cartBadge');
  if(!badge) return;
  const n = parseInt(count || 0, 10);
  badge.textContent = n;
  badge.style.display = n > 0 ? 'inline-flex' : 'none';
}

/* Disable qty buttons when busy */
function setBusyState(isBusy){
  document.querySelectorAll('.qty-btn, .remove-btn, #btnClearCart').forEach(btn=>{
    if(btn.id === 'btnClearCart'){
      // keep disabled if empty later in applyCartState
      btn.dataset.busy = isBusy ? '1' : '0';
      if(isBusy) btn.disabled = true;
      return;
    }
    btn.disabled = !!isBusy;
  });

  const checkoutBtn = document.getElementById('checkoutBtn');
  if(checkoutBtn && isBusy){
    checkoutBtn.style.opacity = '0.85';
  } else if(checkoutBtn){
    checkoutBtn.style.opacity = '';
  }
}

/* Apply updated cart state (expects cart_ajax.php response shape) */
function applyCartState(data){
  document.getElementById('sumSubtotal').textContent = nf(data.grandTotal);
  document.getElementById('sumPayable').textContent  = nf(data.payable);

  const shipEl = document.getElementById('sumShipping');
  if (shipEl){
    shipEl.textContent = (Number(data.shipping || 0) > 0) ? ('Rs. ' + nf(data.shipping)) : 'Free';
  }

  setCartBadge(data.cartCount);

  const items = data.items || {};

  // remove rows not in cart
  document.querySelectorAll('[id^="row-"]').forEach(row => {
    const pid = row.id.replace('row-','');
    if (!items[pid]) row.remove();
  });

  // update qty & subtotal
  Object.keys(items).forEach(pid => {
    const qtyEl = document.getElementById('qty-' + pid);
    if (qtyEl) qtyEl.value = items[pid].qty;

    const subEl = document.getElementById('sub-' + pid);
    if (subEl) subEl.textContent = nf(items[pid].sub_total);
  });

  const empty = (data.cartCount || 0) <= 0 || Object.keys(items).length === 0;

  const emptyBox = document.getElementById('emptyBox');
  const listWrap = document.getElementById('listWrap');
  if(emptyBox) emptyBox.style.display = empty ? 'block' : 'none';
  if(listWrap) listWrap.style.display = empty ? 'none' : 'block';

  const clearBtn = document.getElementById('btnClearCart');
  if(clearBtn){
    // if currently busy, keep it disabled
    const busy = clearBtn.dataset.busy === '1';
    clearBtn.disabled = busy ? true : empty;
  }

  const checkoutBtn = document.getElementById('checkoutBtn');
  if (checkoutBtn){
    checkoutBtn.classList.toggle('disabled', empty);
    checkoutBtn.setAttribute('href', empty ? 'javascript:void(0)' : 'checkout.php');
    if (empty) checkoutBtn.setAttribute('aria-disabled', 'true');
    else checkoutBtn.removeAttribute('aria-disabled');
  }
}

/* Prevent clicking checkout if disabled */
document.getElementById('checkoutBtn')?.addEventListener('click', (e)=>{
  const btn = e.currentTarget;
  if(btn.classList.contains('disabled')){
    e.preventDefault();
    showToast('Your bag is empty');
  }
});

let busy = false;

async function cartAction(action, id=null){
  if (busy) return;

  // confirm clear (professional UX)
  if(action === 'clear'){
    const ok = confirm("Clear all items from your bag?");
    if(!ok) return;
  }

  busy = true;
  setBusyState(true);

  const body = new URLSearchParams();
  body.set('csrf', CSRF_TOKEN);
  body.set('action', action);
  if (id !== null) body.set('id', id);

  try{
    const res = await fetch('cart_ajax.php', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8' },
      body: body.toString()
    });

    const txt = await res.text();
    let data;
    try{ data = JSON.parse(txt); }
    catch(e){
      alert("Server did not return JSON:\n\n" + txt.slice(0, 900));
      return;
    }

    if (!data.ok){
      if (data.error === 'LOGIN_REQUIRED' && data.redirect){
        window.location.href = data.redirect;
        return;
      }
      alert(data.error + (data.details ? ("\n\n" + data.details) : ""));
      return;
    }

    applyCartState(data);

    // friendly toast messages
    if(action === 'inc') showToast('Quantity increased');
    else if(action === 'dec') showToast('Quantity decreased');
    else if(action === 'remove') showToast('Removed from bag');
    else if(action === 'clear') showToast('Bag cleared');
    else showToast('Updated');

  } catch(err){
    console.error(err);
    alert("Network error. Please try again.");
  } finally {
    busy = false;
    setBusyState(false);
  }
}

/* Init */
updateOffsets();
updateHeaderShadow();
window.addEventListener('resize', updateOffsets, { passive:true });
window.addEventListener('scroll', updateHeaderShadow, { passive:true });
if (document.fonts && document.fonts.ready) {
  document.fonts.ready.then(updateOffsets).catch(()=>{});
}
</script>

</body>
</html>

