<?php
declare(strict_types=1);

session_start();
header('Content-Type: application/json; charset=utf-8');

require_once __DIR__ . "/connection.php";

/* Prevent notices/HTML breaking JSON */
ini_set('display_errors', '0');
ini_set('log_errors', '1');
error_reporting(E_ALL);

mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

/* ✅ Ensure $con exists */
if (!isset($con) || !($con instanceof mysqli)) {
  http_response_code(500);
  echo json_encode(['ok' => false, 'error' => 'DB_CONNECTION_MISSING']);
  exit;
}
$con->set_charset('utf8mb4');

/* ===========================
   Config
=========================== */
/* ✅ If you want only logged-in users to use cart ajax, keep true.
   If you want guests to add to cart, set false. */
$REQUIRE_LOGIN = true;

/* ===========================
   Helpers
=========================== */
function json_out(array $data, int $code = 200): void {
  http_response_code($code);
  echo json_encode($data, JSON_UNESCAPED_UNICODE);
  exit;
}

function safe_int($v, int $default = 0): int {
  if ($v === null || is_array($v)) return $default;
  if (is_string($v) && $v !== '' && !preg_match('/^-?\d+$/', $v)) return $default;
  return (int)$v;
}

function ensure_cart(): void {
  if (!isset($_SESSION['cart']) || !is_array($_SESSION['cart'])) {
    $_SESSION['cart'] = [];
  }
}

function get_csrf_session_token(): string {
  // ✅ Support both token keys used across your project
  if (!empty($_SESSION['csrf']) && is_string($_SESSION['csrf'])) return $_SESSION['csrf'];
  if (!empty($_SESSION['csrf_token']) && is_string($_SESSION['csrf_token'])) return $_SESSION['csrf_token'];
  if (!empty($_SESSION['csrf_token']) && is_string($_SESSION['csrf_token'])) return $_SESSION['csrf_token'];
  // If missing, create a default (same style as your index.php)
  $_SESSION['csrf'] = bin2hex(random_bytes(32));
  return $_SESSION['csrf'];
}

function csrf_validate($token): bool {
  if (!is_string($token) || $token === '') return false;
  $sess = get_csrf_session_token();
  return hash_equals($sess, $token);
}

function cart_count(): int {
  ensure_cart();
  // normalize ints to avoid warnings
  $sum = 0;
  foreach ($_SESSION['cart'] as $q) $sum += (int)$q;
  return (int)$sum;
}

/**
 * Recompute totals from DB + remove deleted products from cart.
 * Normalizes quantities (1..99) and returns per-item totals.
 */
function cart_state(mysqli $con): array {
  ensure_cart();

  // Normalize keys/values & drop invalid keys
  $clean = [];
  foreach ($_SESSION['cart'] as $k => $v) {
    $pid = (int)$k;
    if ($pid <= 0) continue;
    $q = (int)$v;
    if ($q < 1) $q = 1;
    if ($q > 99) $q = 99;
    $clean[$pid] = $q;
  }
  $_SESSION['cart'] = $clean;

  $ids = array_keys($_SESSION['cart']);
  $prices = [];

  if (!empty($ids)) {
    $placeholders = implode(',', array_fill(0, count($ids), '?'));
    $types = str_repeat('i', count($ids));

    $stmt = $con->prepare("SELECT id, price FROM products WHERE id IN ($placeholders)");
    $stmt->bind_param($types, ...$ids);
    $stmt->execute();
    $res = $stmt->get_result();

    while ($row = $res->fetch_assoc()) {
      $prices[(int)$row['id']] = (float)$row['price'];
    }
    $stmt->close();
  }

  // remove missing products
  foreach ($ids as $pid) {
    if (!isset($prices[$pid])) unset($_SESSION['cart'][$pid]);
  }

  $items = [];
  $grandTotal = 0.0;

  foreach ($_SESSION['cart'] as $pid => $q) {
    if (!isset($prices[$pid])) continue;
    $sub = $prices[$pid] * (int)$q;
    $grandTotal += $sub;

    $items[(int)$pid] = [
      'qty' => (int)$q,
      'unit_price' => (float)$prices[$pid],
      'sub_total' => (float)$sub,
    ];
  }

  $shipping = 0.0;
  $discount = 0.0;
  $tax = 0.0;
  $payable = max(0.0, ($grandTotal + $shipping + $tax - $discount));

  return [
    'cartCount' => cart_count(),
    'grandTotal' => (float)$grandTotal,
    'payable' => (float)$payable,
    'shipping' => (float)$shipping,
    'tax' => (float)$tax,
    'discount' => (float)$discount,
    'items' => $items
  ];
}

/* ===========================
   Main
=========================== */
try {
  if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    json_out(['ok' => false, 'error' => 'METHOD_NOT_ALLOWED'], 405);
  }

  // ✅ LOGIN REQUIRED (optional)
  if ($GLOBALS['REQUIRE_LOGIN'] ?? false) {
    if (empty($_SESSION['user_id'])) {
      json_out([
        'ok' => false,
        'error' => 'LOGIN_REQUIRED',
        'redirect' => 'Userlogin.php?mode=login&redirect=' . urlencode('cart.php')
      ], 401);
    }
  }

  // ✅ Accept csrf param name from any page: "csrf" or "csrf_token"
  $csrfIncoming = $_POST['csrf'] ?? ($_POST['csrf_token'] ?? null);
  if (!csrf_validate($csrfIncoming)) {
    json_out(['ok' => false, 'error' => 'CSRF_INVALID'], 403);
  }

  ensure_cart();

  $action = (string)($_POST['action'] ?? '');

  /* ========= add_one ========= */
  if ($action === 'add_one') {
    $pid = safe_int($_POST['pid'] ?? 0);
    $qty = safe_int($_POST['qty'] ?? 1);
    $qty = max(1, min(99, $qty));

    if ($pid <= 0) json_out(['ok' => false, 'error' => 'INVALID_PRODUCT'], 400);

    // Validate product exists
    $stmt = $con->prepare("SELECT id FROM products WHERE id=? LIMIT 1");
    $stmt->bind_param('i', $pid);
    $stmt->execute();
    $exists = (bool)$stmt->get_result()->fetch_assoc();
    $stmt->close();

    if (!$exists) json_out(['ok' => false, 'error' => 'PRODUCT_NOT_FOUND'], 404);

    $_SESSION['cart'][$pid] = (int)($_SESSION['cart'][$pid] ?? 0) + $qty;
    if ($_SESSION['cart'][$pid] > 99) $_SESSION['cart'][$pid] = 99;

    $state = cart_state($con);
    json_out(['ok' => true] + $state);
  }

  /* ========= clear ========= */
  if ($action === 'clear') {
    $_SESSION['cart'] = [];
    $state = cart_state($con);
    json_out(['ok' => true] + $state);
  }

  /* ========= cart page actions: inc/dec/setqty/remove ========= */
  $id = safe_int($_POST['id'] ?? 0);
  if ($id <= 0) $id = safe_int($_POST['pid'] ?? 0); // support pid

  if ($id <= 0) json_out(['ok' => false, 'error' => 'INVALID_ID'], 400);

  if (!isset($_SESSION['cart'][$id])) {
    $state = cart_state($con);
    json_out(['ok' => false, 'error' => 'ITEM_NOT_IN_CART'] + $state, 400);
  }

  if ($action === 'inc') {
    $_SESSION['cart'][$id] = min(99, (int)$_SESSION['cart'][$id] + 1);
  } elseif ($action === 'dec') {
    $_SESSION['cart'][$id] = (int)$_SESSION['cart'][$id] - 1;
    if ($_SESSION['cart'][$id] <= 0) unset($_SESSION['cart'][$id]);
  } elseif ($action === 'setqty') {
    $qty = safe_int($_POST['qty'] ?? 1);
    $qty = max(1, min(99, $qty));
    $_SESSION['cart'][$id] = $qty;
  } elseif ($action === 'remove') {
    unset($_SESSION['cart'][$id]);
  } else {
    json_out(['ok' => false, 'error' => 'UNKNOWN_ACTION'], 400);
  }

  $state = cart_state($con);
  json_out(['ok' => true] + $state);

} catch (Throwable $e) {
  json_out(['ok' => false, 'error' => 'SERVER_ERROR'], 500);
}

