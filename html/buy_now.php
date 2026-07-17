<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');

session_start();
require_once __DIR__ . "/connection.php";

ini_set('display_errors', '0');
ini_set('log_errors', '1');
error_reporting(E_ALL);

mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
$con->set_charset('utf8mb4');

/* =========================
   Helpers
========================= */
function json_out(array $data, int $code = 200): void {
  http_response_code($code);
  echo json_encode($data, JSON_UNESCAPED_UNICODE);
  exit;
}

function csrf_validate(?string $token): bool {
  return isset($_SESSION['csrf_token']) && is_string($token) && hash_equals($_SESSION['csrf_token'], $token);
}

/*
  ✅ IMPORTANT FIXES:
  1) Buy Now should NOT add to cart (your current code adds to cart)
  2) Buy Now should store single item in $_SESSION['buy_now'] (matches checkout.php fix)
  3) Redirect should be checkout.php?mode=buynow
  4) Login redirect should return user to index/products (or product page) then buy again
     (but we can still send them to checkout page if you want)
*/

/* =========================
   Main
========================= */
try {
  if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    json_out(['ok' => false, 'error' => 'METHOD_NOT_ALLOWED'], 405);
  }

  if (!csrf_validate($_POST['csrf'] ?? null)) {
    json_out(['ok' => false, 'error' => 'CSRF_INVALID'], 403);
  }

  $pid = (int)($_POST['pid'] ?? 0);
  $qty = (int)($_POST['qty'] ?? 1);
  if ($qty < 1) $qty = 1;
  if ($qty > 99) $qty = 99;

  if ($pid <= 0) {
    json_out(['ok' => false, 'error' => 'INVALID_PRODUCT'], 400);
  }

  // Login required
  if (empty($_SESSION['user_id'])) {
    // after login, go back to products section
    $redirectAfter = 'index.php#products';
    $_SESSION['redirect_after_login'] = $redirectAfter;

    json_out([
      'ok' => false,
      'error' => 'LOGIN_REQUIRED',
      'redirect' => 'Userlogin.php?mode=login&redirect=' . urlencode($redirectAfter)
    ], 401);
  }

  // Validate product exists
  $stmt = $con->prepare("SELECT id FROM products WHERE id=? LIMIT 1");
  $stmt->bind_param('i', $pid);
  $stmt->execute();
  $row = $stmt->get_result()->fetch_assoc();
  $stmt->close();

  if (!$row) {
    json_out(['ok' => false, 'error' => 'PRODUCT_NOT_FOUND'], 404);
  }

  /*
    ✅ BUY NOW SESSION (single-item checkout)
    checkout.php will read this when mode=buynow
  */
  $_SESSION['buy_now'] = [
    'pid' => $pid,
    'qty' => $qty,
    'ts'  => time()
  ];

  // Cart badge count should still reflect real cart, but we don't modify cart here.
  $cartCount = (isset($_SESSION['cart']) && is_array($_SESSION['cart']))
    ? (int)array_sum(array_map('intval', $_SESSION['cart']))
    : 0;

  json_out([
    'ok' => true,
    'cartCount' => $cartCount,
    'redirect' => 'checkout.php?mode=buynow'
  ]);

} catch (Throwable $e) {
  json_out([
    'ok' => false,
    'error' => 'SERVER_ERROR'
    // For debugging only (enable when needed):
    // 'details' => $e->getMessage()
  ], 500);
}

