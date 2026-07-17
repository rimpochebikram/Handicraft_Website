<?php
declare(strict_types=1);

session_start();
require_once __DIR__ . "/connection.php";

mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
$con->set_charset('utf8mb4');

/* =========================
   Helpers
========================= */
function h($v): string {
  return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8');
}

function csrf_token(): string {
  if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
  }
  return $_SESSION['csrf_token'];
}

function csrf_validate(?string $token): bool {
  return isset($_SESSION['csrf_token']) && is_string($token) && hash_equals($_SESSION['csrf_token'], $token);
}

/* =========================
   Messages
========================= */
$error = "";
$success = "";

/* Sticky fields */
$name = "";
$email = "";

if ($_SERVER["REQUEST_METHOD"] === "POST") {

  if (!csrf_validate($_POST['csrf'] ?? null)) {
    http_response_code(403);
    $error = "Invalid request. Please refresh and try again.";
  } else {
    $name  = trim((string)($_POST["name"] ?? ""));
    $email = trim((string)($_POST["email"] ?? ""));
    $pass  = (string)($_POST["password"] ?? "");

    // Basic validation
    if ($name === "" || mb_strlen($name) < 2) {
      $error = "Please enter your full name.";
    } elseif ($email === "" || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
      $error = "Please enter a valid email address.";
    } elseif ($pass === "" || strlen($pass) < 6) {
      $error = "Password must be at least 6 characters.";
    } else {

      // Normalize email to avoid duplicates with different casing/spaces
      $emailNorm = mb_strtolower($email);

      // Check if email already exists
      $check = $con->prepare("SELECT id FROM users WHERE email = ? LIMIT 1");
      $check->bind_param("s", $emailNorm);
      $check->execute();
      $exists = $check->get_result()->fetch_assoc();
      $check->close();

      if ($exists) {
        $error = "Email already registered.";
      } else {

        $passwordHash = password_hash($pass, PASSWORD_DEFAULT);
        if ($passwordHash === false) {
          $error = "Could not secure your password. Please try again.";
        } else {
          $stmt = $con->prepare("INSERT INTO users (name, email, password) VALUES (?, ?, ?)");
          $stmt->bind_param("sss", $name, $emailNorm, $passwordHash);
          $stmt->execute();
          $stmt->close();

          // Success message + clear sticky fields
          $success = "Registration successful. You can now login.";
          $name = "";
          $email = "";
        }
      }
    }
  }
}

$csrf = csrf_token();
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Register | Handicraft Store</title>
<link href="https://fonts.googleapis.com/css2?family=Roboto:wght@400;500;700&display=swap" rel="stylesheet">

<style>
:root{
  --bg:#f9f7f2;
  --card:#ffffff;
  --text:#0f172a;
  --muted:#6b7280;
  --border:#e5e7eb;
  --brand:#2c3e50;
  --brand2:#1a252f;
  --radius:12px;
  --shadow:0 10px 30px rgba(0,0,0,0.15);
  --danger:#b91c1c;
  --dangerBg:#fff5f5;
  --success:#047857;
  --successBg:#ecfdf5;
}

*{box-sizing:border-box}
body{
  font-family:'Roboto', sans-serif;
  background: var(--bg);
  display:flex;
  justify-content:center;
  align-items:center;
  min-height:100vh;
  margin:0;
  padding:20px;
  color: var(--text);
}

.register-box{
  background: var(--card);
  padding: 38px;
  width: min(420px, 100%);
  border-radius: var(--radius);
  box-shadow: var(--shadow);
  border: 1px solid rgba(0,0,0,.04);
}

.register-box h2{
  text-align:center;
  margin: 0 0 22px;
  color: var(--brand);
}

.alert{
  border-radius: 10px;
  padding: 10px 12px;
  margin-bottom: 12px;
  font-weight: 700;
  font-size: 14px;
  text-align:center;
  border: 1px solid transparent;
}

.alert.error{
  color: var(--danger);
  background: var(--dangerBg);
  border-color: rgba(185,28,28,.25);
}

.alert.success{
  color: var(--success);
  background: var(--successBg);
  border-color: rgba(4,120,87,.25);
}

label{
  display:block;
  font-size: 12px;
  font-weight: 800;
  color: var(--muted);
  margin: 12px 0 6px;
  text-transform: uppercase;
  letter-spacing:.06em;
}

input{
  width: 100%;
  padding: 12px;
  border-radius: 10px;
  border: 1px solid var(--border);
  font-size: 15px;
  outline:none;
  transition: border-color .2s, box-shadow .2s;
}

input:focus{
  border-color: rgba(44,62,80,.65);
  box-shadow: 0 0 0 4px rgba(44,62,80,.10);
}

button{
  width: 100%;
  padding: 12px;
  background: var(--brand);
  color: white;
  border: none;
  border-radius: 10px;
  font-size: 16px;
  font-weight: 800;
  cursor: pointer;
  margin-top: 16px;
  transition: transform .12s ease, background .2s ease;
}

button:hover{
  background: var(--brand2);
  transform: translateY(-1px);
}

button:active{ transform: translateY(0); }

.small{
  text-align:center;
  margin-top: 14px;
  color: var(--muted);
  font-size: 14px;
}

.small a{
  color: var(--brand);
  font-weight: 800;
  text-decoration:none;
}

.small a:hover{ text-decoration:underline; }
</style>
</head>

<body>
  <div class="register-box">
    <h2>Create Account</h2>

    <?php if ($error !== ""): ?>
      <div class="alert error"><?= h($error) ?></div>
    <?php endif; ?>

    <?php if ($success !== ""): ?>
      <div class="alert success"><?= h($success) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="on" novalidate>
      <input type="hidden" name="csrf" value="<?= h($csrf) ?>">

      <label for="name">Full name</label>
      <input id="name" type="text" name="name" placeholder="Full name" required
             value="<?= h($name) ?>" autocomplete="name">

      <label for="email">Email address</label>
      <input id="email" type="email" name="email" placeholder="Email address" required
             value="<?= h($email) ?>" autocomplete="email">

      <label for="password">Password</label>
      <input id="password" type="password" name="password" placeholder="Password" required
             minlength="6" autocomplete="new-password">

      <button type="submit">Register</button>
    </form>

    <p class="small">Already have an account? <a href="login.php">Login</a></p>
  </div>
</body>
</html>

