<?php
declare(strict_types=1);

session_start();
require_once __DIR__ . '/includes/app.php';

/* ===========================
   Site info
=========================== */
$siteName = "Handicraft Store";
$siteDesc = "Discover Nepal’s timeless craftsmanship — Each piece is carefully shaped and finished by skilled hands, bringing out rich details, smooth textures, and a lasting shine that stands the test of time.";

/* ===========================
   Helpers
=========================== */
if (!function_exists('h')) {
  function h($v): string {
    return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
  }
}

/* ✅ Safer image src (prevents broken/unsafe src like javascript:/data:) */
if (!function_exists('safe_image_src')) {
  function safe_image_src(?string $src): string {
    $src = trim((string)$src);
    if ($src === '' || preg_match('~^\s*(javascript:|data:)~i', $src)) return 'assets/no-image.png';
    if (strpos($src, '..') !== false) return 'assets/no-image.png';
    $isHttp = (bool)preg_match('~^https?://~i', $src);
    $isRelative = (bool)preg_match('~^[a-zA-Z0-9_\-./]+$~', $src);
    return ($isHttp || $isRelative) ? $src : 'assets/no-image.png';
  }
}

/* ===========================
   CSRF (fallback if not in app.php)
=========================== */
if (!function_exists('csrf_token')) {
  function csrf_token(): string {
    if (empty($_SESSION['csrf'])) {
      $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
    return (string)$_SESSION['csrf'];
  }
}
if (!function_exists('csrf_validate')) {
  function csrf_validate($token): bool {
    return isset($_SESSION['csrf']) && is_string($token) && hash_equals((string)$_SESSION['csrf'], (string)$token);
  }
}

/* ===========================
   DB connection (from includes/app.php)
=========================== */
$con = $GLOBALS['con'] ?? null;
if (!$con || !($con instanceof mysqli)) {
  http_response_code(500);
  die("Database connection not available. Make sure includes/app.php sets \$con as mysqli.");
}

/* ===========================
   ✅ Schema helpers (bug fix: avoid SHOW COLUMNS error if table missing)
=========================== */
if (!function_exists('table_exists')) {
  function table_exists(mysqli $con, string $table): bool {
    $db = $con->query("SELECT DATABASE() AS db")->fetch_assoc()['db'] ?? '';
    if ($db === '') return false;

    $sql = "SELECT 1
            FROM information_schema.TABLES
            WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?
            LIMIT 1";
    $stmt = $con->prepare($sql);
    if (!$stmt) return false;
    $stmt->bind_param("ss", $db, $table);
    $stmt->execute();
    $res = $stmt->get_result();
    $ok = (bool)($res && $res->num_rows > 0);
    $stmt->close();
    return $ok;
  }
}

if (!function_exists('column_exists')) {
  function column_exists(mysqli $con, string $table, string $column): bool {
    if (!table_exists($con, $table)) return false;

    $db = $con->query("SELECT DATABASE() AS db")->fetch_assoc()['db'] ?? '';
    if ($db === '') return false;

    $sql = "SELECT 1
            FROM information_schema.COLUMNS
            WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND COLUMN_NAME = ?
            LIMIT 1";
    $stmt = $con->prepare($sql);
    if (!$stmt) return false;
    $stmt->bind_param("sss", $db, $table, $column);
    $stmt->execute();
    $res = $stmt->get_result();
    $ok = (bool)($res && $res->num_rows > 0);
    $stmt->close();
    return $ok;
  }
}

/* ===========================
   Page-wide CSRF token
=========================== */
$csrf = csrf_token();

/* ===========================
   Handle adding products to cart (bulk)
=========================== */
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['add_selected_to_cart'])) {

  if (!csrf_validate($_POST['csrf'] ?? null)) {
    http_response_code(403);
    die("Invalid CSRF token");
  }

  if (!isset($_SESSION['user_id'])) {
    $_SESSION['redirect_after_login'] = 'index.php#products';
    header('Location: Userlogin.php?mode=login&redirect=' . urlencode($_SESSION['redirect_after_login']));
    exit;
  }

  $selected = $_POST['selected_products'] ?? [];
  if (!is_array($selected) || empty($selected)) {
    header('Location: index.php#products');
    exit;
  }

  $ids = [];
  foreach ($selected as $pid) {
    $pid = (int)$pid;
    if ($pid > 0) $ids[] = $pid;
  }
  $ids = array_values(array_unique($ids));

  if (empty($ids)) {
    http_response_code(400);
    die("Invalid products");
  }

  $qtyMap = $_POST['qty'] ?? [];
  if (!is_array($qtyMap)) $qtyMap = [];

  $placeholders = implode(',', array_fill(0, count($ids), '?'));
  $types = str_repeat('i', count($ids));

  $stmt = $con->prepare("SELECT id FROM products WHERE id IN ($placeholders)");
  if (!$stmt) {
    http_response_code(500);
    die("Prepare failed");
  }
  $stmt->bind_param($types, ...$ids);
  $stmt->execute();
  $res = $stmt->get_result();

  $exists = [];
  while ($row = $res->fetch_assoc()) {
    $exists[(int)$row['id']] = true;
  }
  $stmt->close();

  if (!isset($_SESSION['cart']) || !is_array($_SESSION['cart'])) {
    $_SESSION['cart'] = [];
  }

  foreach ($ids as $pid) {
    if (!isset($exists[$pid])) continue;

    $q = isset($qtyMap[$pid]) ? (int)$qtyMap[$pid] : 1;
    $q = max(1, min(99, $q));

    $_SESSION['cart'][$pid] = (int)(($_SESSION['cart'][$pid] ?? 0) + $q);
  }

  header('Location: index.php#products');
  exit;
}

/* ===========================
   Data
=========================== */
$hasCategory = column_exists($con, 'products', 'category');
$cartCount = (isset($_SESSION['cart']) && is_array($_SESSION['cart']))
  ? (int)array_sum(array_map('intval', $_SESSION['cart']))
  : 0;

/* ===========================
   Logged-in user display name (shows in header)
=========================== */
$userDisplayName = '';
if (isset($_SESSION['user_id'])) {
  $userDisplayName =
    (string)($_SESSION['user_name']
      ?? $_SESSION['username']
      ?? $_SESSION['name']
      ?? $_SESSION['full_name']
      ?? '');

  // ✅ Bug fix: only try users table if it exists
  if ($userDisplayName === '' && table_exists($con, 'users') && column_exists($con, 'users', 'id')) {
    $nameCol = null;
    foreach (['name', 'username', 'full_name', 'email'] as $col) {
      if (column_exists($con, 'users', $col)) { $nameCol = $col; break; }
    }
    if ($nameCol) {
      $uid = (int)$_SESSION['user_id'];
      $stmtU = $con->prepare("SELECT `$nameCol` AS nm FROM `users` WHERE `id`=? LIMIT 1");
      if ($stmtU) {
        $stmtU->bind_param('i', $uid);
        $stmtU->execute();
        $rowU = $stmtU->get_result()->fetch_assoc();
        $stmtU->close();

        $userDisplayName = (string)($rowU['nm'] ?? '');
        if ($userDisplayName !== '') {
          $_SESSION['user_name'] = $userDisplayName; // cache for next loads
        }
      }
    }
  }
}

$categories = [];
if ($hasCategory) {
  $resCat = $con->query("SELECT DISTINCT category FROM products WHERE category <> '' ORDER BY category");
  if ($resCat) {
    while ($r = $resCat->fetch_assoc()) {
      $categories[] = (string)$r['category'];
    }
  }
}

/* ✅ Bug fix: also respect is_active if column exists */
$selectCols = "id, name, price, image" . ($hasCategory ? ", category" : "");
$where = "1=1";
if (column_exists($con, 'products', 'is_active')) $where .= " AND is_active = 1";

$stmt = $con->prepare("SELECT $selectCols FROM products WHERE $where ORDER BY id DESC");
$stmt->execute();
$res = $stmt->get_result();

$products = [];
while ($row = $res->fetch_assoc()) {
  $products[] = $row;
}
$stmt->close();

/* ===========================
   Render product card
=========================== */
function render_product_card(array $row, bool $hasCategory, string $badgeText = 'Artisan'): void {
  $pid   = (int)($row['id'] ?? 0);
  $name  = (string)($row['name'] ?? '');
  $price = (float)($row['price'] ?? 0);
  $img   = safe_image_src((string)($row['image'] ?? ''));
  $cat   = $hasCategory ? (string)($row['category'] ?? '') : '';
  ?>
  <article class="product"
    data-id="<?= $pid ?>"
    data-name="<?= h($name) ?>"
    data-price="<?= h((string)$price) ?>"
    data-category="<?= h($cat) ?>"
  >
    <div class="product-header">
      <span class="badge"><?= h($badgeText) ?></span>

      <a class="product-media" href="product.php?id=<?= $pid ?>" aria-label="View <?= h($name) ?>">
        <img
          loading="lazy"
          src="<?= h($img) ?>"
          alt="<?= h($name) ?>"
          data-fallback="assets/no-image.png"
        />
      </a>
    </div>

    <div class="product-body">
      <div class="product-info">
        <div class="small-cat">
          <?php if ($hasCategory && $cat !== ''): ?>
            <?= h($cat) ?>
          <?php else: ?>
            Premium Craft
          <?php endif; ?>
        </div>

        <h3 class="product-title">
          <a href="product.php?id=<?= $pid ?>"><?= h($name) ?></a>
        </h3>

        <div class="price">Rs. <?= number_format($price, 0) ?></div>
      </div>

      <div class="product-actions-grid">
        <button class="btn btn-dark" type="button" data-action="add" data-pid="<?= $pid ?>">
          <i class="fa fa-cart-plus"></i> Add
        </button>

        <button class="btn btn-gold" type="button" data-action="buy" data-pid="<?= $pid ?>">
          Buy Now
        </button>

        <button class="btn btn-outline-wa" type="button" data-action="wa" data-pid="<?= $pid ?>" aria-label="WhatsApp">
          <i class="fab fa-whatsapp"></i>
        </button>

        <a class="btn btn-outline" href="product.php?id=<?= $pid ?>" aria-label="Details">
          <i class="fa fa-eye"></i>
        </a>
      </div>
    </div>
  </article>
  <?php
}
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
<title><?= h($siteName) ?> | Premium Handmade Collection</title>
<meta name="description" content="<?= h($siteDesc) ?>"/>

<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>

<!-- ✅ Bug fix: you were using fonts you did NOT import (Playfair Display, Plus Jakarta Sans).
     This imports the fonts you actually use in CSS below. -->
<link href="https://fonts.googleapis.com/css2?family=Playfair+Display:wght@600;700;800&family=Inter:wght@400;500;600;700;800;900&family=Plus+Jakarta+Sans:wght@500;600;700;800&display=swap" rel="stylesheet">

<style>
:root{
  --bg: #fdfbf7;
  --surface: #ffffff;
  --surface-2: #f4f4f5;

  --primary: #1e293b; /* Slate 800 */
  --primary-hover: #0f172a; /* Slate 900 */

  --gold: #d4af37;
  --gold-dark: #b5952f;

  --text-main: #1c1917;
  --text-muted: #57534e;

  --border: #e7e5e4;

  --radius-sm: 10px;
  --radius-md: 14px;
  --radius-lg: 24px;

  --container: 1280px;

  --shadow-sm: 0 1px 2px 0 rgb(0 0 0 / 0.06);
  --shadow-md: 0 10px 18px rgb(0 0 0 / 0.10);
  --shadow-lg: 0 18px 30px rgb(0 0 0 / 0.14);
  --shadow-xl: 0 28px 50px rgb(0 0 0 / 0.18);

  --topbar-h: 0px;
  --header-h: 0px;
  --app-offset: 0px;

  --trans: 240ms cubic-bezier(0.4, 0, 0.2, 1);
}

*, *::before, *::after { margin:0; padding:0; box-sizing:border-box; }
html { scroll-behavior: smooth; }
body {
  font-family: 'Inter', system-ui, -apple-system, Segoe UI, Arial, sans-serif;
  background-color: var(--bg);
  background-image: radial-gradient(rgba(231,229,228,.65) 1px, transparent 1px);
  background-size: 32px 32px;
  color: var(--text-main);
  line-height: 1.6;
  -webkit-font-smoothing: antialiased;
  padding-top: var(--app-offset);
}

img { display: block; max-width: 100%; height: auto; }
a { text-decoration: none; color: inherit; transition: color var(--trans), transform var(--trans); }
button, input, select { font-family: inherit; }

.container {
  width: 100%;
  max-width: var(--container);
  margin: 0 auto;
  padding: 0 24px;
}

h1, h2, h3, h4 {
  font-family: 'Playfair Display', serif;
  font-weight: 800;
  color: var(--primary);
}

/* Buttons */
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 8px;

  min-height: 44px;
  padding: 11px 18px;

  border-radius: var(--radius-sm);
  font-size: 0.86rem;
  font-weight: 800;
  letter-spacing: 0.06em;
  text-transform: uppercase;

  line-height: 1;
  cursor: pointer;
  border: 1px solid transparent;

  transition: transform var(--trans), box-shadow var(--trans), background var(--trans), border-color var(--trans), color var(--trans);
  box-shadow: var(--shadow-sm);
  white-space: nowrap;
  user-select: none;
}
.btn i { line-height: 1; display:inline-block; }
.btn:hover { transform: translateY(-2px); }
.btn:active { transform: translateY(0px); }

.btn-dark {
  background-color: var(--primary);
  color: #fff;
  border-color: var(--primary);
}
.btn-dark:hover {
  background-color: var(--primary-hover);
  box-shadow: var(--shadow-lg);
}

.btn-gold {
  background-color: var(--gold);
  color: #111;
  border-color: var(--gold);
}
.btn-gold:hover {
  background-color: var(--gold-dark);
  box-shadow: var(--shadow-lg);
  color:#fff;
}

.btn-outline {
  background-color: #fff;
  color: var(--text-main);
  border: 1px solid var(--border);
  box-shadow: var(--shadow-sm);
}
.btn-outline:hover {
  border-color: var(--primary);
  color: var(--primary);
  box-shadow: var(--shadow-md);
}

.btn-outline-wa {
  background: #f0fdf4;
  color: #16a34a;
  border: 1px solid #dcfce7;
}
.btn-outline-wa:hover {
  background-color: #16a34a;
  color: #fff;
  border-color: #16a34a;
  box-shadow: var(--shadow-md);
}

.btn-pill { border-radius: 999px; padding: 10px 22px; }

/* Top Bar */
.topbar {
  position: fixed;
  top: 0; left: 0; right: 0;
  background: var(--primary);
  color: rgba(255,255,255,0.92);
  font-size: 0.82rem;
  font-weight: 800;
  z-index: 1000;
  padding: 10px 0;
  border-bottom: 1px solid rgba(255,255,255,0.08);
}
.topbar-content {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 14px;
  flex-wrap: wrap;
}
.topbar a:hover { color: var(--gold); }
.topbar-contact { display: flex; gap: 18px; flex-wrap: wrap; }

/* Header & Nav */
header {
  position: fixed;
  top: var(--topbar-h);
  left: 0; right: 0;
  background: rgba(255,255,255,0.9);
  backdrop-filter: blur(12px);
  border-bottom: 1px solid var(--border);
  z-index: 999;
  padding: 12px 0;
  transition: box-shadow var(--trans);
}
header.scrolled { box-shadow: var(--shadow-md); }

.navbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
}

.brand {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 200px;
}
.brand img { height: 48px; width: auto; }
.brand-text h1 {
  font-size: 1.35rem;
  line-height: 1;
  letter-spacing: -0.02em;
}
.brand-text small{
  font-family: 'Plus Jakarta Sans', sans-serif;
  font-size: .75rem;
  color: var(--text-muted);
  font-weight: 800;
  text-transform: uppercase;
  letter-spacing: .08em;
}

.nav-links { display: flex; gap: 28px; align-items: center; }
.nav-links a {
  font-weight: 800;
  font-size: 0.95rem;
  color: var(--text-main);
  position: relative;
}
.nav-links a::after {
  content: '';
  position: absolute;
  bottom: -6px; left: 0; width: 0; height: 2px;
  background: var(--gold);
  transition: width var(--trans);
}
.nav-links a:hover::after { width: 100%; }

.nav-icons { display: flex; gap: 12px; align-items: center; }

.icon-btn {
  position: relative;
  width: 44px; height: 44px;
  display: flex; align-items: center; justify-content: center;
  border-radius: 50%;
  border: 1px solid var(--border);
  color: var(--text-main);
  background: #fff;
  transition: transform var(--trans), border-color var(--trans), color var(--trans), box-shadow var(--trans);
}
.icon-btn:hover { border-color: var(--primary); color: var(--primary); transform: translateY(-2px); box-shadow: var(--shadow-sm); }

@keyframes pulseRing {
  0% { transform: translateY(0) scale(1); box-shadow: 0 0 0 0 rgba(212,175,55,.35); }
  70% { transform: translateY(-2px) scale(1.02); box-shadow: 0 0 0 10px rgba(212,175,55,0); }
  100% { transform: translateY(0) scale(1); box-shadow: 0 0 0 0 rgba(212,175,55,0); }
}
.icon-btn.pulse, .cart-icon.pulse { animation: pulseRing 600ms ease-out; }

.badge-count {
  position: absolute;
  top: -8px; right: -8px;
  background: var(--gold);
  color: #111;
  font-size: 0.78rem;
  font-weight: 900;
  height: 26px; width: 26px;
  border-radius: 50%;
  display: flex; align-items: center; justify-content: center;
  border: 2px solid #fff;
  opacity: 0; transform: scale(0.5);
  transition: opacity var(--trans), transform var(--trans);
  box-shadow: var(--shadow-md);
}
.badge-count.visible { opacity: 1; transform: scale(1); }

.mobile-toggle { display: none; background: none; border: none; font-size: 22px; color: var(--primary); cursor: pointer; }

.user-bubble{
  display:inline-flex;
  align-items:center;
  gap:8px;
  padding: 10px 14px;
  border: 1px solid var(--border);
  border-radius: 999px;
  background: #fff;
  font-weight: 900;
  color: var(--primary);
  box-shadow: var(--shadow-sm);
  transition: transform var(--trans), box-shadow var(--trans), border-color var(--trans);
}
.user-bubble:hover{
  transform: translateY(-2px);
  box-shadow: var(--shadow-md);
  border-color: var(--primary);
}
.user-bubble i{ color: var(--gold-dark); }
.user-name{
  max-width: 170px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.cart-link{
  display:flex;
  align-items:center;
  gap:10px;
  padding: 6px 12px 6px 6px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background:#fff;
  box-shadow: var(--shadow-sm);
  transition: transform var(--trans), box-shadow var(--trans), border-color var(--trans);
}
.cart-link:hover{
  border-color: var(--primary);
  transform: translateY(-2px);
  box-shadow: var(--shadow-md);
}
.cart-icon{
  position:relative;
  width:44px; height:44px;
  border-radius:50%;
  display:flex;
  align-items:center;
  justify-content:center;
  border: 1px solid var(--border);
  background:#fff;
  transition: border-color var(--trans);
}
.cart-link:hover .cart-icon{ border-color: var(--primary); }
.cart-label{
  font-weight: 900;
  color: var(--primary);
  letter-spacing: 0.02em;
}

/* Hero */
.hero { padding: 60px 0 10px; }
.hero-inner {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 40px;
  align-items: center;
  background: #fff;
  padding: 56px;
  border-radius: var(--radius-lg);
  box-shadow: var(--shadow-xl);
  border: 1px solid rgba(0,0,0,0.03);
  position: relative;
  overflow: hidden;
}
.hero-inner::before {
  content: ''; position: absolute; top:0; left:0; width:6px; height:100%;
  background: var(--gold);
}
.hero-content h2 { font-size: 3.1rem; line-height: 1.1; margin-bottom: 18px; }
.hero-content p {
  font-size: 1.08rem;
  color: var(--text-muted);
  margin-bottom: 26px;
  max-width: 60ch;
  font-weight: 650;
}
.hero-actions { display: flex; gap: 14px; flex-wrap: wrap; }

.hero-features {
  display: grid;
  grid-template-columns: repeat(2, 1fr);
  gap: 18px;
}
.feature-box {
  padding: 22px;
  background: var(--surface-2);
  border-radius: var(--radius-md);
  transition: transform var(--trans), box-shadow var(--trans), background var(--trans);
  border: 1px solid rgba(0,0,0,0.03);
}
.feature-box:hover { background: #fff; box-shadow: var(--shadow-md); transform: translateY(-3px); }
.feature-box i { font-size: 22px; color: var(--gold); margin-bottom: 10px; }
.feature-box h4 { font-size: 1rem; margin-bottom: 4px; font-family: 'Plus Jakarta Sans', sans-serif; font-weight: 900; }
.feature-box span { font-size: 0.88rem; color: var(--text-muted); font-weight: 650; }

/* Products */
.section-title { text-align: center; margin: 58px 0 30px; }
.section-title h3 { font-size: 2.4rem; margin-bottom: 10px; }
.section-title p { color: var(--text-muted); font-weight: 800; }

.controls-bar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 18px;
  background: #fff;
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  margin-bottom: 32px;
  box-shadow: var(--shadow-sm);
  flex-wrap: wrap;
  gap: 14px;
}
.search-wrap { flex: 1; min-width: 280px; position: relative; }
.search-wrap i { position: absolute; left: 14px; top: 50%; transform: translateY(-50%); color: var(--text-muted); }
.search-input {
  width: 100%;
  padding: 12px 12px 12px 42px;
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  outline: none;
  transition: border-color var(--trans), box-shadow var(--trans);
  font-weight: 700;
}
.search-input:focus { border-color: var(--primary); box-shadow: 0 0 0 3px rgba(30, 41, 59, 0.12); }

.filter-group { display: flex; gap: 12px; flex-wrap: wrap; }
.custom-select {
  padding: 12px 36px 12px 16px;
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  background: #fff url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' fill='none' viewBox='0 0 24 24' stroke='%2357534e'%3E%3Cpath stroke-linecap='round' stroke-linejoin='round' stroke-width='2' d='M19 9l-7 7-7-7'%3E%3C/path%3E%3C/svg%3E") no-repeat right 12px center;
  background-size: 16px;
  appearance: none;
  cursor: pointer;
  font-weight: 800;
  color: var(--text-main);
  outline: none;
}
.custom-select:focus { border-color: var(--primary); box-shadow: 0 0 0 3px rgba(30, 41, 59, 0.10); }

.grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
  gap: 28px;
  padding-bottom: 40px;
}
.product {
  background: #fff;
  border-radius: var(--radius-md);
  border: 1px solid var(--border);
  overflow: hidden;
  transition: transform var(--trans), box-shadow var(--trans), border-color var(--trans);
  position: relative;
  display: flex;
  flex-direction: column;
}
.product:hover {
  transform: translateY(-8px);
  box-shadow: var(--shadow-xl);
  border-color: rgba(212, 175, 55, 0.35);
}

.product-header { position: relative; background: #fcfcfc; overflow: hidden; padding-top: 100%; }
.product-media {
  position: absolute; inset: 0;
  display: flex; align-items: center; justify-content: center;
  padding: 24px;
}
.product-media img {
  width: 100%;
  height: 100%;
  object-fit: contain;
  transition: transform 500ms ease;
  filter: drop-shadow(0 6px 10px rgba(0,0,0,0.08));
}
.product:hover .product-media img { transform: scale(1.08); }

.badge {
  position: absolute;
  top: 12px; left: 12px;
  background: rgba(255,255,255,0.9);
  backdrop-filter: blur(6px);
  padding: 6px 12px;
  border-radius: 999px;
  font-size: 0.7rem;
  font-weight: 900;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--primary);
  z-index: 2;
  box-shadow: var(--shadow-sm);
  border: 1px solid rgba(0,0,0,0.04);
}

.product-body {
  padding: 18px;
  flex: 1;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 14px;
  border-top: 1px solid var(--border);
}
.small-cat {
  font-size: 0.75rem;
  color: var(--gold-dark);
  font-weight: 900;
  text-transform: uppercase;
  margin-bottom: 4px;
}
.product-title { font-size: 1.12rem; line-height: 1.35; margin-bottom: 8px; }
.product-title a:hover { color: var(--gold-dark); }
.price { font-family: 'Playfair Display', serif; font-size: 1.25rem; color: var(--primary); font-weight: 900; }

.product-actions-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 10px;
  margin-top: 6px;
}

/* Map */
.map-section { padding: 58px 0; background: #fff; border-top: 1px solid var(--border); }
.map-container {
  display: grid;
  grid-template-columns: 1fr 1.5fr;
  gap: 0;
  border-radius: var(--radius-lg);
  overflow: hidden;
  box-shadow: var(--shadow-lg);
  border: 1px solid var(--border);
}
.map-info { padding: 40px; background: var(--primary); color: #fff; }
.map-info h3 { color: #fff; font-size: 2rem; margin-bottom: 16px; }
.info-row { display: flex; gap: 14px; margin-bottom: 18px; align-items: flex-start; }
.info-row i { color: var(--gold); margin-top: 5px; }
.map-cta { margin-top: 18px; display:inline-flex; }
.map-frame iframe { width: 100%; height: 100%; min-height: 320px; border: 0; display:block; }

/* Footer */
footer { background: #0f172a; color: #94a3b8; padding: 56px 0 18px; }
.footer-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 38px;
  margin-bottom: 34px;
}
.footer h4 { color: #fff; margin-bottom: 16px; font-size: 1.1rem; }
.footer a { display: block; margin-bottom: 12px; font-weight: 800; }
.footer a:hover { color: var(--gold); transform: translateX(4px); }
.copyright {
  border-top: 1px solid rgba(255,255,255,0.1);
  padding-top: 22px;
  text-align: center;
  font-size: 0.85rem;
}

/* Toast */
.toast {
  position: fixed;
  bottom: 24px; left: 50%;
  transform: translateX(-50%) translateY(18px);
  background: var(--primary);
  color: #fff;
  padding: 12px 18px;
  border-radius: 999px;
  box-shadow: var(--shadow-xl);
  display: flex; align-items: center; gap: 10px;
  opacity: 0; pointer-events: none;
  transition: opacity var(--trans), transform var(--trans);
  z-index: 2000;
  font-weight: 800;
}
.toast.show { opacity: 1; transform: translateX(-50%) translateY(0); pointer-events: auto; }
.toast i { color: #4ade80; }

/* Mobile Drawer */
.drawer { position: fixed; inset: 0; z-index: 2000; display:none; }
.drawer.is-open { display:block; }
.drawer-backdrop { position: absolute; inset: 0; background: rgba(0,0,0,0.5); }
.drawer-panel {
  position: absolute; top: 0; right: 0; bottom: 0; width: 320px;
  background: #fff;
  transform: translateX(100%);
  transition: transform var(--trans);
  padding: 22px;
  display: flex; flex-direction: column; gap: 14px;
}
.drawer.is-open .drawer-panel { transform: translateX(0); }
.drawer-head { display:flex; justify-content:space-between; align-items:center; gap: 10px; }
.drawer-head h3 { font-size: 1.2rem; }
.drawer-close {
  width: 42px; height: 42px;
  border-radius: 999px;
  border: 1px solid var(--border);
  background: #fff;
  cursor: pointer;
}
.drawer-link {
  font-size: 1.05rem;
  font-weight: 900;
  color: var(--primary);
  padding: 12px 10px;
  border-bottom: 1px solid var(--border);
}

/* Responsive */
@media (max-width: 900px) {
  .hero-inner { grid-template-columns: 1fr; padding: 34px; text-align: center; }
  .hero-inner::before { width: 100%; height: 6px; top: 0; left: 0; }
  .hero-actions { justify-content: center; }
  .hero-features { text-align: left; }
  .nav-links, .nav-icons .btn-pill { display: none; }
  .mobile-toggle { display: block; }
  .map-container { grid-template-columns: 1fr; }

  .cart-link{ padding:0; border:none; box-shadow:none; }
  .cart-label{ display:none; }
}

/* Anchor offset */
section[id], footer[id]{ scroll-margin-top: calc(var(--app-offset) + 14px); }
</style>
</head>

<body>

<!-- Topbar -->
<div class="topbar" id="topbar">
  <div class="container topbar-content">
    <span><i class="fa fa-truck-fast"></i> &nbsp; Worldwide Shipping from Lalitpur</span>
    <div class="topbar-contact">
      <a href="tel:+9779840151586"><i class="fa fa-phone"></i> +977-9840151586</a>
      <a href="mailto:RimpocheArunaHandicraft@gmail.com"><i class="fa fa-envelope"></i> Support</a>
    </div>
  </div>
</div>

<!-- Header -->
<header id="siteHeader">
  <div class="container navbar">
    <a class="brand" href="index.php">
      <img
        src="rimpoche_logo.png"
        alt="Logo"
        data-fallback="assets/no-image.png"
      />
      <div class="brand-text">
        <h1>Rimpoche Aruna Handicraft</h1>
      </div>
    </a>

    <nav class="nav-links" aria-label="Primary">
      <a href="#products">Collection</a>
      <?php if (isset($_SESSION['user_id'])): ?>
        <a href="my_orders.php">My Orders</a>
      <?php endif; ?>
      <a href="#contact">Contact</a>
    </nav>

    <div class="nav-icons">
      <?php if (isset($_SESSION['user_id'])): ?>
        <a href="my_orders.php" class="user-bubble" aria-label="My Account">
          <i class="fa fa-user"></i>
          <span class="user-name"><?= h($userDisplayName !== '' ? $userDisplayName : 'My Account') ?></span>
        </a>
      <?php else: ?>
        <a href="Userlogin.php?mode=login" class="icon-btn" aria-label="Login">
          <i class="fa fa-user"></i>
        </a>
      <?php endif; ?>

      <a href="cart.php" class="cart-link" id="cartIconBtn" aria-label="Cart (<?= (int)$cartCount ?> items)">
        <span class="cart-icon">
          <i class="fa fa-shopping-bag"></i>
          <span id="cartBadge" class="badge-count <?= $cartCount > 0 ? 'visible' : '' ?>"><?= (int)$cartCount ?></span>
        </span>
        <span class="cart-label">Cart</span>
      </a>

      <?php if (isset($_SESSION['user_id'])): ?>
        <a href="logout.php" class="btn btn-outline btn-pill">Logout</a>
      <?php else: ?>
        <a href="Userlogin.php?mode=login" class="btn btn-dark btn-pill">Sign In</a>
      <?php endif; ?>

      <button class="mobile-toggle" id="menuOpen" type="button" aria-label="Open menu">
        <i class="fa fa-bars"></i>
      </button>
    </div>
  </div>
</header>

<!-- Mobile Drawer -->
<div class="drawer" id="mobileDrawer" aria-hidden="true">
  <div class="drawer-backdrop" id="menuBackdrop"></div>
  <div class="drawer-panel" role="dialog" aria-modal="true" aria-label="Mobile menu">
    <div class="drawer-head">
      <h3>Menu</h3>
      <button class="drawer-close" id="menuClose" type="button" aria-label="Close menu">
        <i class="fa fa-times"></i>
      </button>
    </div>

    <a href="#products" class="drawer-link" data-close-drawer="1">Collection</a>
    <?php if (isset($_SESSION['user_id'])): ?>
      <a href="my_orders.php" class="drawer-link" data-close-drawer="1">My Orders</a>
    <?php endif; ?>
    <a href="cart.php" class="drawer-link" data-close-drawer="1">Cart (<?= (int)$cartCount ?>)</a>
    <a href="#contact" class="drawer-link" data-close-drawer="1">Contact Us</a>

    <?php if (isset($_SESSION['user_id'])): ?>
      <a href="my_orders.php" class="btn btn-outline" style="margin-top:10px;">My Account</a>
      <a href="logout.php" class="btn btn-dark">Logout</a>
    <?php else: ?>
      <a href="Userlogin.php?mode=login" class="btn btn-dark" style="margin-top:10px;">Login / Sign Up</a>
    <?php endif; ?>
  </div>
</div>

<!-- Hero -->
<section class="hero">
  <div class="container">
    <div class="hero-inner">
      <div class="hero-content">
        <h2>Handcrafted heritage <br>for modern living.</h2>
        <p><?= h($siteDesc) ?></p>
        <div class="hero-actions">
          <a class="btn btn-dark btn-pill" href="#products">Shop Collection</a>
          <a class="btn btn-outline btn-pill" href="#visit">Visit Store</a>
        </div>
      </div>

      <div class="hero-features" aria-label="Highlights">
        <div class="feature-box">
          <i class="fa fa-shield-halved"></i>
          <h4>Secure</h4>
          <span>Protected payments</span>
        </div>
        <div class="feature-box">
          <i class="fa fa-truck-fast"></i>
          <h4>Fast</h4>
          <span>Dispatch in 24h</span>
        </div>
        <div class="feature-box">
          <i class="fa fa-gem"></i>
          <h4>Authentic</h4>
          <span>100% Handmade</span>
        </div>
        <div class="feature-box">
          <i class="fa fa-award"></i>
          <h4>Premium</h4>
          <span>Curated quality</span>
        </div>
      </div>
    </div>
  </div>
</section>

<!-- Products -->
<section id="products">
  <div class="container">
    <div class="section-title">
      <h3>Curated Collection</h3>
      <p>Discover our finest authentic pieces</p>
    </div>

    <div class="controls-bar" aria-label="Product filters">
      <div class="search-wrap">
        <i class="fa fa-search"></i>
        <input type="search" class="search-input" id="searchInput" placeholder="Search handcrafted items...">
      </div>

      <div class="filter-group">
        <?php if ($hasCategory): ?>
          <select class="custom-select" id="catSelect" aria-label="Category">
            <option value="__all__">All Categories</option>
            <?php foreach ($categories as $c): ?>
              <option value="<?= h($c) ?>"><?= h($c) ?></option>
            <?php endforeach; ?>
          </select>
        <?php endif; ?>

        <select class="custom-select" id="sortSelect" aria-label="Sort">
          <option value="new">Newest First</option>
          <option value="price_asc">Price: Low to High</option>
          <option value="price_desc">Price: High to Low</option>
          <option value="name_asc">Name: A → Z</option>
        </select>
      </div>
    </div>

    <div class="no-results" id="noResults" style="display:none; text-align:center; padding:40px; color:var(--text-muted); font-weight:900;">
      <i class="fa fa-magnifying-glass" style="font-size:32px; margin-bottom:10px; opacity:0.5;"></i>
      <p>No products found matching your criteria.</p>
    </div>

    <div class="grid" id="productsGrid">
      <?php foreach ($products as $row): ?>
        <?php render_product_card($row, $hasCategory, 'Handicraft'); ?>
      <?php endforeach; ?>
    </div>
  </div>
</section>

<!-- Map & Location -->
<section class="map-section" id="visit">
  <div class="container">
    <div class="map-container">
      <div class="map-info">
        <h3>Visit Our Shop</h3>
        <p style="opacity:0.9; margin-bottom:18px; font-weight:650;">
          Experience the craftsmanship in person. We welcome collectors and enthusiasts.
        </p>

        <div class="info-row">
          <i class="fa fa-location-dot"></i>
          <div>
            <strong>Address</strong><br>
            Nagbahal, Lalitpur<br>Nepal
          </div>
        </div>

        <div class="info-row">
          <i class="fa fa-clock"></i>
          <div>
            <strong>Opening Hours</strong><br>
            Sun - Fri: 10:00 AM - 6:00 PM
          </div>
        </div>

        <a class="btn btn-gold map-cta" href="https://www.google.com/maps?q=Ashok%20Party%20Palace" target="_blank" rel="noopener">
          Get Directions
        </a>
      </div>

      <div class="map-frame">
        <iframe
          src="https://www.google.com/maps?q=Ashok%20Party%20Palace&output=embed"
          loading="lazy"
          referrerpolicy="no-referrer-when-downgrade"
          allowfullscreen
          title="Store Map"
        ></iframe>
      </div>
    </div>
  </div>
</section>

<!-- Footer -->
<footer id="contact" class="footer">
  <div class="container">
    <div class="footer-grid">
      <div class="footer-col">
        <h4>Handicraft Store</h4>
        <p style="font-size:0.92rem; line-height:1.8; font-weight:650;">
          Preserving heritage through authentic handmade crafts. Every piece tells a story of Nepalese artistry.
        </p>
      </div>

      <div class="footer-col">
        <h4>Support</h4>
        <a href="#">Shipping Policy</a>
        <a href="#">Returns & Exchange</a>
        <a href="#contact">Contact Us</a>
        <a href="#">Privacy Policy</a>
      </div>

      <div class="footer-col">
        <h4>Get in Touch</h4>
        <a href="tel:+9779840151586">+977-9840151586</a>
        <a href="mailto:RimpocheArunaHandicraft@gmail.com">RimpocheArunaHandicraft@gmail.com</a>
        <div style="display:flex; gap:10px; margin-top:10px;">
          <a href="https://www.facebook.com/RimpocheArunaHandicraft/" aria-label="Facebook"><i class="fab fa-facebook fa-lg"></i></a>
          <a href="https://www.instagram.com/rimpoche_aruna_handicraft/" aria-label="Instagram"><i class="fab fa-instagram fa-lg"></i></a>
        </div>
      </div>
    </div>

    <div class="copyright">
      &copy; 2026 Handicraft Store. All rights reserved. Designed for Excellence.
    </div>
  </div>
</footer>

<!-- Toast Notification -->
<div class="toast" id="toast" role="status" aria-live="polite">
  <i class="fa fa-check-circle"></i>
  <span id="toastText">Added to cart</span>
</div>

<script>
const CSRF_TOKEN = <?= json_encode($csrf) ?>;

/* Layout offsets */
function updateOffsets(){
  const topbar = document.getElementById('topbar');
  const header = document.getElementById('siteHeader');
  const tbH = topbar ? Math.ceil(topbar.getBoundingClientRect().height) : 0;
  const hdH = header ? Math.ceil(header.getBoundingClientRect().height) : 0;
  document.documentElement.style.setProperty('--topbar-h', tbH + 'px');
  document.documentElement.style.setProperty('--header-h', hdH + 'px');
  document.documentElement.style.setProperty('--app-offset', (tbH + hdH) + 'px');
}

/* Header shadow */
function updateHeaderShadow(){
  const h = document.getElementById('siteHeader');
  if(!h) return;
  h.classList.toggle('scrolled', window.scrollY > 20);
}

/* Image fallback */
function applyImageFallback(){
  const imgs = document.querySelectorAll('img[data-fallback]');
  imgs.forEach(img => {
    const useFallback = () => {
      const fb = img.getAttribute('data-fallback');
      if(fb && img.src !== fb) img.src = fb;
    };

    img.addEventListener('error', useFallback, { once:true });
    if (img.complete && img.naturalWidth === 0) useFallback();
  });
}

/* Toast */
let toastTimer = null;
function showToast(msg){
  const t = document.getElementById('toast');
  const txt = document.getElementById('toastText');
  if(!t || !txt) return;
  txt.textContent = msg || 'Done';
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(()=> t.classList.remove('show'), 1900);
}

/* Cart badge + pulse */
function setCartBadge(count){
  const badge = document.getElementById('cartBadge');
  const n = parseInt(count || 0, 10);

  if(badge){
    badge.textContent = n;
    badge.classList.toggle('visible', n > 0);
  }

  const cartLink = document.getElementById('cartIconBtn');
  if(cartLink){
    cartLink.setAttribute('aria-label', `Cart (${n} items)`);
  }

  const icon = document.querySelector('#cartIconBtn .cart-icon') || cartLink;
  if(icon){
    icon.classList.add('pulse');
    setTimeout(()=> icon.classList.remove('pulse'), 650);
  }
}

/* Safe JSON */
async function safeJson(res){
  const text = await res.text();
  try { return JSON.parse(text); }
  catch(e){
    console.error("Invalid JSON:", text);
    return { ok:false, error:"Server returned invalid response." };
  }
}

/* Add to cart */
async function addOneProduct(pid){
  const body = new URLSearchParams();
  body.set('action','add_one');
  body.set('csrf', CSRF_TOKEN);
  body.set('pid', pid);
  body.set('qty', 1);

  const res = await fetch('cart_ajax.php',{
    method:'POST',
    headers:{'Content-Type':'application/x-www-form-urlencoded; charset=UTF-8'},
    body: body.toString()
  });

  const data = await safeJson(res);

  if(!data.ok){
    if(data.error === 'LOGIN_REQUIRED' && data.redirect){
      window.location.href = data.redirect;
      return null;
    }
    alert(data.error || 'Failed to add');
    return null;
  }

  setCartBadge(data.cartCount);
  return data;
}

/* WhatsApp */
function chatOnWhatsApp(pid){
  const card = document.querySelector(`.product[data-id="${pid}"]`);
  if(!card) return;

  const name = card.getAttribute("data-name") || "Product";
  const cat = card.getAttribute("data-category") || "";
  const priceRaw = card.getAttribute("data-price") || "0";

  const msg =
`Namaste! I am interested in this item:

*Name:* ${name}
*Category:* ${cat}
*Price:* Rs. ${Math.round(Number(priceRaw || 0)).toLocaleString()}

Is this available?`;

  window.location.href = `https://wa.me/9779840151586?text=${encodeURIComponent(msg)}`;
}

/* Drawer */
const drawer = document.getElementById('mobileDrawer');
const menuOpen = document.getElementById('menuOpen');
const menuClose = document.getElementById('menuClose');
const menuBackdrop = document.getElementById('menuBackdrop');

function openDrawer(){
  if(!drawer) return;
  drawer.classList.add('is-open');
  drawer.setAttribute('aria-hidden','false');
  document.body.style.overflow = 'hidden';
}
function closeDrawer(){
  if(!drawer) return;
  drawer.classList.remove('is-open');
  drawer.setAttribute('aria-hidden','true');
  document.body.style.overflow = '';
}

menuOpen?.addEventListener('click', openDrawer);
menuClose?.addEventListener('click', closeDrawer);
menuBackdrop?.addEventListener('click', closeDrawer);
document.addEventListener('keydown', (e)=>{ if(e.key === 'Escape') closeDrawer(); });

/* Click handlers */
document.addEventListener('click', async (e) => {
  const btn = e.target.closest('button[data-action]');
  if(btn){
    const action = btn.getAttribute('data-action');
    const pid = parseInt(btn.getAttribute('data-pid'), 10);
    if(!pid) return;

    if(action === 'add'){
      btn.disabled = true;
      const oldHtml = btn.innerHTML;
      btn.innerHTML = '<i class="fa fa-circle-notch fa-spin"></i> Adding';
      const r = await addOneProduct(pid);
      btn.disabled = false;
      btn.innerHTML = oldHtml;
      if(r) showToast('Added to Cart');
    }

    if(action === 'buy'){
      // Buy now -> direct checkout page
      const qty = 1;
      window.location.href = `checkout.php?mode=buynow&pid=${encodeURIComponent(pid)}&qty=${encodeURIComponent(qty)}`;
      return;
    }

    if(action === 'wa'){
      chatOnWhatsApp(pid);
    }
    return;
  }

  if(e.target.closest('[data-close-drawer="1"]')){
    closeDrawer();
  }
});

/* Search + Category + Sort */
const searchInput = document.getElementById('searchInput');
const catSelect = document.getElementById('catSelect');
const sortSelect = document.getElementById('sortSelect');
const grid = document.getElementById('productsGrid');
const noResults = document.getElementById('noResults');

function getItems(){ return Array.from(grid?.querySelectorAll('.product') || []); }

function applyFilter(){
  const q = (searchInput?.value || '').trim().toLowerCase();
  const cat = catSelect ? (catSelect.value || '__all__') : '__all__';

  let visible = 0;
  for(const el of getItems()){
    const name = (el.getAttribute('data-name') || '').toLowerCase();
    const c = (el.getAttribute('data-category') || '');
    const matchName = !q || name.includes(q);
    const matchCat = (cat === '__all__') || (c === cat);
    const show = matchName && matchCat;
    el.style.display = show ? '' : 'none';
    if(show) visible++;
  }
  if(noResults) noResults.style.display = (visible === 0) ? 'block' : 'none';
}

function applySort(){
  const mode = sortSelect?.value || 'new';
  const items = getItems();

  const visibleItems = items.filter(el => el.style.display !== 'none');
  const hiddenItems = items.filter(el => el.style.display === 'none');

  const toNum = (v) => parseFloat(v || '0') || 0;

  visibleItems.sort((a,b)=>{
    const an = (a.getAttribute('data-name') || '').toLowerCase();
    const bn = (b.getAttribute('data-name') || '').toLowerCase();
    const ap = toNum(a.getAttribute('data-price'));
    const bp = toNum(b.getAttribute('data-price'));
    const aid = toNum(a.getAttribute('data-id'));
    const bid = toNum(b.getAttribute('data-id'));

    if(mode === 'price_asc') return ap - bp;
    if(mode === 'price_desc') return bp - ap;
    if(mode === 'name_asc') return an.localeCompare(bn);
    return bid - aid; // newest
  });

  for(const el of [...visibleItems, ...hiddenItems]) grid.appendChild(el);
}

searchInput?.addEventListener('input', ()=>{ applyFilter(); applySort(); });
catSelect?.addEventListener('change', ()=>{ applyFilter(); applySort(); });
sortSelect?.addEventListener('change', ()=>{ applySort(); });

/* Init */
updateOffsets();
updateHeaderShadow();
applyImageFallback();
applyFilter();
applySort();

window.addEventListener('resize', ()=> updateOffsets(), { passive:true });
window.addEventListener('scroll', ()=> updateHeaderShadow(), { passive:true });

if (document.fonts && document.fonts.ready) {
  document.fonts.ready.then(()=> updateOffsets()).catch(()=>{});
}
</script>

</body>
</html>


