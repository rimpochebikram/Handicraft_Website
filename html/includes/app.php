<?php
// includes/app.php
// Shared bootstrap: session hardening, CSRF helpers, schema detection

require_once __DIR__ . '/../connection.php';

/* ===========================
   Security headers (safe)
=========================== */
if (!headers_sent()) {
  header('X-Frame-Options: SAMEORIGIN');
  header('X-Content-Type-Options: nosniff');
  header('Referrer-Policy: strict-origin-when-cross-origin');
}

/* ===========================
   Session hardening
   IMPORTANT: only set ini/cookie params BEFORE session_start
=========================== */
$secure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off');

// Only change session settings if session is NOT active yet (prevents warnings)
if (session_status() !== PHP_SESSION_ACTIVE) {

  // ini_set must be before session_start
  ini_set('session.use_strict_mode', '1');

  // cookie params must be before session_start
  if (PHP_VERSION_ID >= 70300) {
    session_set_cookie_params([
      'lifetime' => 0,
      'path' => '/',
      'secure' => $secure,
      'httponly' => true,
      'samesite' => 'Lax',
    ]);
  } else {
    session_set_cookie_params(0, '/; samesite=Lax', '', $secure, true);
  }

  session_start();
}

/* Regenerate session ID once per session (fixation protection) */
if (!isset($_SESSION['__init'])) {
  $_SESSION['__init'] = true;
  session_regenerate_id(true);
}

/* ===========================
   CSRF helpers
=========================== */
function csrf_token(): string {
  if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
  }
  return (string)$_SESSION['csrf_token'];
}

function csrf_validate(?string $token): bool {
  return isset($_SESSION['csrf_token']) && is_string($token) && hash_equals((string)$_SESSION['csrf_token'], (string)$token);
}

/* ===========================
   JSON helper for endpoints
=========================== */
function json_out(array $payload, int $status = 200): void {
  http_response_code($status);
  if (!headers_sent()) {
    header('Content-Type: application/json; charset=UTF-8');
  }
  echo json_encode($payload);
  exit;
}

/* ===========================
   Schema helpers
=========================== */
function current_db(mysqli $con): string {
  static $db = null;
  if ($db !== null) return $db;

  $res = $con->query("SELECT DATABASE() AS db");
  $row = $res ? $res->fetch_assoc() : null;
  $db = $row['db'] ?? '';
  return (string)$db;
}

function table_exists(mysqli $con, string $table): bool {
  $db = current_db($con);
  if ($db === '') return false;

  $sql = "SELECT 1 FROM information_schema.tables WHERE table_schema=? AND table_name=? LIMIT 1";
  $stmt = $con->prepare($sql);
  if (!$stmt) return false;

  $stmt->bind_param('ss', $db, $table);
  $stmt->execute();
  $res = $stmt->get_result();
  return (bool)($res && $res->fetch_row());
}

function column_exists(mysqli $con, string $table, string $column): bool {
  $db = current_db($con);
  if ($db === '') return false;

  $sql = "SELECT 1 FROM information_schema.columns WHERE table_schema=? AND table_name=? AND column_name=? LIMIT 1";
  $stmt = $con->prepare($sql);
  if (!$stmt) return false;

  $stmt->bind_param('sss', $db, $table, $column);
  $stmt->execute();
  $res = $stmt->get_result();
  return (bool)($res && $res->fetch_row());
}

